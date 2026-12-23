//! Mappings of tmpfs files: their pages are the file's, shared or copied
//! on write, and a page the file drops stays with the mappings that hold
//! it until they let go.

use alloc::sync::Arc;

use abi::{OpenFlags, Timespec, AT_FDCWD};
use vfs::{
    tmpfs::Tmpfs, Caller, Cred, Dev, FdTable, FileSystem, FsContext, Host, Inode, OpenFile, Vfs,
};

use super::{check, memory::Memory, Test, TestResult};
use crate::{
    dev,
    mm::{
        self, frame,
        user::{
            Access, AddressSpace, Backing, Fault, FileObject, Placement, Protection, Sharing,
            VmaName,
        },
        VirtAddr, PAGE_SIZE,
    },
};

const PAGE: u64 = PAGE_SIZE as u64;
const RW: Protection = Protection::READ.union(Protection::WRITE);

pub(super) const TESTS: &[Test] = &[
    ("shared_and_private", shared_and_private),
    ("page_outlives_its_file", page_outlives_its_file),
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

fn returns_memory() -> TestResult {
    // The first runs allocate the page tables of the dynamic region that
    // stay for good, so they come before the baseline.
    shared_and_private()?;
    page_outlives_its_file()?;
    let before = Memory::now();
    shared_and_private()?;
    page_outlives_its_file()?;
    before.is_back()
}
