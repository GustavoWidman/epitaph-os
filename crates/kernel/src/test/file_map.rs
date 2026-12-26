//! Mappings of tmpfs files: their pages are the file's, shared or copied
//! on write, and a page the file drops stays with the mappings that hold
//! it until they let go.

use alloc::sync::Arc;

use abi::{OpenFlags, Timespec, AT_FDCWD};
use vfs::{
    tmpfs::Tmpfs, Caller, Cred, Dev, FdTable, FileSystem, FsContext, Host, Inode, OpenFile,
    PageSet, Vfs,
};

use super::{check, memory::Memory, Test, TestResult};
use crate::{
    dev,
    mm::{
        self, frame,
        paging::{self, PageFlags},
        user::{
            Access, AddressSpace, Backing, Fault, FileObject, MemoryObject, Placement, Protection,
            Sharing, Traits, VmaName,
        },
        VirtAddr, PAGE_SIZE,
    },
};

const PAGE: u64 = PAGE_SIZE as u64;
const RW: Protection = Protection::READ.union(Protection::WRITE);

pub(super) const TESTS: &[Test] = &[
    ("shared_and_private", shared_and_private),
    ("page_outlives_its_file", page_outlives_its_file),
    ("faults_in_order", faults_in_order),
    ("returns_memory", returns_memory),
];

struct Zero;

impl Host for Zero {
    fn now(&self) -> Timespec {
        Timespec::default()
    }
}

/// A tmpfs with nothing in it.
pub(super) fn tree() -> Vfs {
    let root = Tmpfs::new(Dev::new(0, 99), Arc::new(Zero), 0o755);
    Vfs::new(root as Arc<dyn FileSystem>, Arc::new(dev::Devices))
}

/// A file of two pages, `first` at the start of each, in a tmpfs of its
/// own.
fn create(first: &[u8]) -> Result<Arc<OpenFile>, &'static str> {
    create_in(&tree(), first)
}

/// The same with the name `/file` in `vfs`.
pub(super) fn create_in(vfs: &Vfs, first: &[u8]) -> Result<Arc<OpenFile>, &'static str> {
    let (fs, files, cred) = (
        FsContext::new(vfs.root()),
        FdTable::new(0),
        Arc::new(Cred::root()),
    );
    let caller = Caller {
        fs: &fs,
        files: &files,
        cred: &cred,
    };
    let flags = OpenFlags::O_CREAT | OpenFlags::O_RDWR;
    let file = vfs
        .open(&caller, AT_FDCWD, b"/file", flags, 0o644)
        .map_err(|_| "creating the file failed")?;
    for page in 0..2 {
        file.pwrite(first, page * PAGE as i64)
            .map_err(|_| "writing the file failed")?;
    }
    file.truncate(2 * PAGE as i64)
        .map_err(|_| "sizing the file failed")?;
    Ok(file)
}

fn inode(file: &OpenFile) -> &Arc<dyn Inode> {
    file.path().expect("the file has a path").inode()
}

fn map(
    space: &mut AddressSpace,
    file: &Arc<OpenFile>,
    sharing: Sharing,
) -> Result<VirtAddr, &'static str> {
    let object =
        FileObject::new(file.clone(), true).map_err(|_| "a tmpfs file has no pages to map")?;
    space
        .map(
            Placement::Anywhere,
            2 * PAGE_SIZE,
            RW,
            sharing,
            Backing::Object {
                object: Arc::new(object),
                first_page: 0,
            },
            VmaName::Anonymous,
        )
        .map_err(|_| "mapping the file failed")
}

fn read<const N: usize>(space: &mut AddressSpace, addr: VirtAddr) -> Option<[u8; N]> {
    let mut bytes = [0u8; N];
    space.copy_from_user(addr, &mut bytes).ok().map(|()| bytes)
}

fn file_bytes<const N: usize>(file: &OpenFile, offset: u64) -> Result<[u8; N], &'static str> {
    let mut bytes = [0u8; N];
    inode(file)
        .read_at(offset, &mut bytes)
        .map_err(|_| "reading the file failed")?;
    Ok(bytes)
}

fn shared_and_private() -> TestResult {
    let file = create(b"file")?;
    let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
    let shared = map(&mut space, &file, Sharing::Shared)?;
    let private = map(&mut space, &file, Sharing::Private)?;
    check(
        read::<4>(&mut space, private) == Some(*b"file"),
        "a private mapping does not show the file",
    )?;
    space
        .copy_to_user(shared, b"SHRD")
        .map_err(|_| "writing the shared mapping failed")?;
    check(
        file_bytes::<4>(&file, 0)? == *b"SHRD",
        "a write through a shared mapping did not reach the file",
    )?;
    check(
        read::<4>(&mut space, private) == Some(*b"SHRD"),
        "a private mapping does not show the file before its first write",
    )?;
    let page = VirtAddr::new(private.as_u64() + PAGE);
    space
        .copy_to_user(page, b"PRIV")
        .map_err(|_| "writing the private mapping failed")?;
    check(
        file_bytes::<4>(&file, PAGE)? == *b"file",
        "a write through a private mapping reached the file",
    )?;
    check(
        read::<4>(&mut space, VirtAddr::new(shared.as_u64() + PAGE)) == Some(*b"file"),
        "the shared mapping sees a private mapping's write",
    )?;
    check(
        space.handle_fault(VirtAddr::new(shared.as_u64() + 2 * PAGE), Access::Read)
            == Err(Fault::Unmapped),
        "the mapping reaches past its end",
    )
}

/// The file drops a page a mapping still maps: the page keeps its bytes
/// and stays allocated, owned by the mapping alone, until the mapping lets
/// it go; then a touch past the file's end is a bus error.
fn page_outlives_its_file() -> TestResult {
    let file = create(b"kept")?;
    let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
    let shared = map(&mut space, &file, Sharing::Shared)?;
    check(
        read::<4>(&mut space, shared) == Some(*b"kept"),
        "the shared mapping does not show the file",
    )?;
    inode(&file)
        .setattr(&vfs::SetAttr {
            size: Some(0),
            ..vfs::SetAttr::default()
        })
        .map_err(|_| "truncating the file failed")?;
    let frame = mm::paging::query(space.root().table(), shared)
        .map(|(frame, _)| frame)
        .ok_or("the mapped page is gone")?;
    let info = frame::page_info(frame);
    check(
        info.state() == frame::FrameState::Allocated && info.refcount() == 1,
        "the page the file dropped was freed under its mapping",
    )?;
    check(
        read::<4>(&mut space, shared) == Some(*b"kept"),
        "the page the file dropped lost its bytes",
    )?;
    space.file_truncated(inode(&file), 0);
    check(
        space.handle_fault(shared, Access::Read) == Err(Fault::Bus),
        "a page past the end of a truncated file did not raise a bus error",
    )
}

/// How many pages a fault maps of a file that is in memory: 16 at first and
/// for a program that goes anywhere, and 64 once a program went through the
/// 64 before, also from one last-level table to the next. Those that come with
/// the page of the fault count as used after as many before them.
fn faults_in_order() -> TestResult {
    const PAGES: u64 = 1000;
    const HOLE: u64 = 140;
    const TABLE: u64 = 512 * PAGE;
    let file = create(b"file")?;
    for page in (2..PAGES).filter(|page| *page != HOLE) {
        file.pwrite(b"page", (page * PAGE) as i64)
            .map_err(|_| "writing the file failed")?;
    }
    let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
    let object: Arc<dyn MemoryObject> = Arc::new(
        FileObject::new(file.clone(), true).map_err(|_| "a tmpfs file has no pages to map")?,
    );
    let base = 8 * TABLE;
    let end = base + PAGES * PAGE;
    // Each fault, and the runs of pages that are mapped after it, by their
    // first page and their end.
    type Steps<'a> = &'a [(u64, &'a [(u64, u64)])];
    let in_order: Steps = &[
        (0, &[(0, 16)]),
        (16, &[(0, 32)]),
        (32, &[(0, 48)]),
        (48, &[(0, 64)]),
        (64, &[(0, 128)]),
        (128, &[(0, HOLE), (HOLE + 1, 192)]),
        // What is not all mapped is not gone through.
        (192, &[(0, HOLE), (HOLE + 1, 208)]),
        // Not the first page of a group, and one with nothing before it.
        (469, &[(0, HOLE), (HOLE + 1, 208), (464, 480)]),
        (448, &[(0, HOLE), (HOLE + 1, 208), (448, 480)]),
        (480, &[(0, HOLE), (HOLE + 1, 208), (448, 496)]),
        (496, &[(0, HOLE), (HOLE + 1, 208), (448, 512)]),
        (512, &[(0, HOLE), (HOLE + 1, 208), (448, 576)]),
        (960, &[(0, HOLE), (HOLE + 1, 208), (448, 576), (960, 976)]),
        (
            912,
            &[
                (0, HOLE),
                (HOLE + 1, 208),
                (448, 576),
                (912, 928),
                (960, 976),
            ],
        ),
    ];
    let at_the_end: Steps = &[
        (896, &[(896, 912)]),
        (912, &[(896, 928)]),
        (928, &[(896, 944)]),
        (944, &[(896, 960)]),
        (960, &[(896, 1000)]),
    ];
    let at_random: Steps = &[
        (0, &[(0, 16)]),
        (16, &[(0, 32)]),
        (32, &[(0, 48)]),
        (48, &[(0, 64)]),
        (64, &[(0, 80)]),
    ];
    // The pages that the program may never use, by the first and their end.
    let unused: [&[(u64, u64)]; 3] = [
        &[(1, 16), (449, 469), (470, 480), (913, 928), (961, 976)],
        &[(897, 912)],
        &[(1, 16), (17, 32), (33, 48), (49, 64), (65, 80)],
    ];
    for ((traits, steps), unused) in [
        (Traits::NONE, in_order),
        (Traits::NONE, at_the_end),
        (Traits::RANDOM, at_random),
    ]
    .into_iter()
    .zip(unused)
    {
        let backing = Backing::Object {
            object: object.clone(),
            first_page: 0,
        };
        let place = Placement::Fixed(VirtAddr::new(base));
        let len = PAGES as usize * PAGE_SIZE;
        space
            .map(place, len, RW, Sharing::Shared, backing, VmaName::Anonymous)
            .map_err(|_| "mapping the file failed")?;
        space.change_traits(base..end, traits, Traits::NONE);
        for (page, wanted) in steps {
            space
                .handle_fault(VirtAddr::new(base + page * PAGE), Access::Read)
                .map_err(|_| "a read of the mapping failed")?;
            let is_mapped = |page: &u64| {
                let virt = VirtAddr::new(base + page * PAGE);
                paging::query(space.root().table(), virt).is_some()
            };
            let mapped = (0..PAGES).filter(is_mapped);
            if !mapped.eq(wanted.iter().flat_map(|&(first, end)| first..end)) {
                crate::log!(
                    Error,
                    "after a fault on page {page}, not {wanted:?} are mapped"
                );
                return Err("a fault mapped other pages than it should");
            }
        }
        let table = space.root().table();
        for page in 0..PAGES {
            let virt = VirtAddr::new(base + page * PAGE);
            if paging::query(table, virt).is_none() {
                continue;
            }
            // An aarch64 CPU may fault at a page that is not marked.
            let is_unused = cfg!(target_arch = "x86_64")
                && unused
                    .iter()
                    .any(|&(first, end)| (first..end).contains(&page));
            if paging::take_young(table, virt) == is_unused {
                crate::log!(Error, "page {page} is to be unused: {is_unused}");
                return Err("a page counts as used that is not, or the other way round");
            }
        }
    }
    Ok(())
}

/// Which pages of a file on the disk of `fs`, with blocks of a page, get
/// ready for stores by one, and take them without a fault: 16 and then 64
/// once a program stored to as many before in order, and no more than a store
/// needs otherwise.
pub(super) fn stores_in_order(fs: Arc<dyn FileSystem>) -> TestResult {
    const PAGES: u64 = 300;
    const DROPPED: u64 = 140;
    const HOLE: u64 = 200;
    let vfs = Vfs::new(fs, Arc::new(dev::Devices));
    let file = create_in(&vfs, b"file")?;
    let node = inode(&file);
    for page in (0..PAGES).filter(|page| *page != HOLE) {
        // The last page is not whole.
        let len = if page == PAGES - 1 { 100 } else { PAGE_SIZE };
        file.pwrite(&[1; PAGE_SIZE][..len], (page * PAGE) as i64)
            .map_err(|_| "writing the file failed")?;
    }
    let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
    let object = FileObject::new(file.clone(), true).map_err(|_| "a file has no pages to map")?;
    let base = 8 * 512 * PAGE;
    let backing = Backing::Object {
        object: Arc::new(object),
        first_page: 0,
    };
    let place = Placement::Fixed(VirtAddr::new(base));
    let len = PAGES as usize * PAGE_SIZE;
    space
        .map(place, len, RW, Sharing::Shared, backing, VmaName::Anonymous)
        .map_err(|_| "mapping the file failed")?;

    // Stores to `pages`, after which those of `wanted` differ from the disk.
    let store = |space: &mut AddressSpace,
                 pages: &mut dyn Iterator<Item = u64>,
                 wanted: &dyn Fn(u64) -> bool| {
        for page in pages {
            let virt = VirtAddr::new(base + page * PAGE);
            while let Err(fault) = space.handle_fault(virt, Access::Write) {
                let missing = space.take_missing().filter(|_| fault == Fault::Missing);
                let missing = missing.ok_or("a store to the mapping failed")?;
                missing.resolve().map_err(|_| "a page takes no stores")?;
            }
        }
        for page in 0..PAGES {
            let virt = VirtAddr::new(base + page * PAGE);
            let entry = paging::query(space.root().table(), virt);
            let takes = entry.is_some_and(|(_, flags)| flags.contains(PageFlags::WRITE));
            if node.page_writable(page) != wanted(page) || takes != wanted(page) {
                crate::log!(
                    Error,
                    "page {page} is ready for stores or not, takes: {takes}"
                );
                return Err("other pages are ready for stores than should be");
            }
        }
        Ok(())
    };
    let clean = |space: &mut AddressSpace| {
        // The writeback does so where a process has the file mapped.
        let mut all = PageSet::new();
        all.insert(0..PAGES);
        space.write_protect_file(node, &all);
        node.fsync(false).map_err(|_| "fsync failed")?;
        // Nobody has the page mapped the first time, so it goes.
        node.wont_need(DROPPED..DROPPED + 1);
        Ok::<_, &str>(())
    };
    clean(&mut space)?;
    store(&mut space, &mut (0..1), &|page| page == 0)?;
    store(&mut space, &mut (1..16), &|page| page < 16)?;
    for (page, end) in [
        (16, 32),
        (32, 48),
        (48, 64),
        (64, 128),
        (128, DROPPED),
        (DROPPED, DROPPED + 1),
        (141, 142),
        (142, 143),
        (143, 144),
        (144, 160),
        (160, 176),
        (176, 192),
        (192, HOLE),
        (HOLE, HOLE + 1),
    ] {
        store(&mut space, &mut (page..page + 1), &|page| page < end)?;
    }
    store(&mut space, &mut (HOLE + 1..208), &|page| page < 208)?;
    for (page, end) in [(208, 224), (224, 240), (240, 256), (256, PAGES - 1)] {
        store(&mut space, &mut (page..page + 1), &|page| page < end)?;
    }
    // One page of each few, none of which begins to go in order.
    for step in [16, 17, 64, 65] {
        clean(&mut space)?;
        store(&mut space, &mut (0..PAGES).step_by(step), &|page| {
            page.is_multiple_of(step as u64)
        })?;
    }
    clean(&mut space)?;
    space.change_traits(base..base + PAGES * PAGE, Traits::RANDOM, Traits::NONE);
    store(&mut space, &mut (0..33), &|page| page < 33)
}

fn returns_memory() -> TestResult {
    // The first runs allocate the page tables of the dynamic region that
    // stay for good, so they come before the baseline.
    shared_and_private()?;
    page_outlives_its_file()?;
    let before = Memory::at_rest()?;
    shared_and_private()?;
    page_outlives_its_file()?;
    before.is_back()
}
