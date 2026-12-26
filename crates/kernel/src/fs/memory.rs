//! Filesystems whose files are in memory alone, on their way to the next
//! kernel: what the initramfs was unpacked into, and that of the files without
//! a name. The record has all of them but the bytes of files, which stay in
//! their pages.

use alloc::{
    collections::BTreeSet,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{mem, ptr::NonNull};

use ::cgroup::memory::Kind;
use abi::Errno;
use handover::{
    parts::{Contents, MemoryFilesystem, MemoryNode, Object, Owner},
    sort_by_key, Error, Record, Why,
};
use spin::Once;
use vfs::{
    places::HeldFiles,
    tmpfs::{self, Keeper, Tmpfs, Tree},
    Dev, FileSystem, Inode, Page,
};

#[cfg(feature = "handover")]
use super::MEMFD;
use super::{Kernel, DEVFS_DEV, MEMFD_DEV, NODES, ROOT_DEV};
use crate::{
    kexec::{
        kept::{self, Kept},
        memory::push,
        programs,
    },
    log,
    mm::{self, user::arrive::Own, PhysAddr, PAGE_SIZE},
    sched::reschedule_if_needed,
    time,
};

const PAGE: u64 = PAGE_SIZE as u64;

/// What the initramfs was unpacked into, for as long as something uses it.
pub(super) static ROOT: Once<Weak<Tmpfs>> = Once::new();

/// Adds the filesystems to `record` that are there without a program, and that
/// has those on disks already.
#[cfg(feature = "handover")]
pub fn leave(record: &mut Record, kept: &mut Kept) -> Result<(), Errno> {
    let root = ROOT.get().and_then(Weak::upgrade);
    let nameless = MEMFD.get().map(|(fs, _)| fs.clone());
    let on_disks = record.disk_filesystems.last().map_or(0, |at| at.number);
    let all = root.into_iter().chain(nameless);
    let all: Vec<_> = (on_disks + 1..).zip(all).collect();
    leave_all(&all, HeldFiles::new(), record, kept)
}

/// Adds these `filesystems`, each with its number, which rise, to `record`, and
/// the pages of their files to `kept`. Files that are `nameless` go along. No
/// program changes them meanwhile, and the drivers wait with the nodes of their
/// devices.
pub(crate) fn leave_all(
    filesystems: &[(u32, Arc<Tmpfs>)],
    mut nameless: HeldFiles,
    record: &mut Record,
    kept: &mut Kept,
) -> Result<(), Errno> {
    let mut tree = Tree::default();
    let _nodes = NODES.lock();
    sort_by_key(&mut nameless, |(of, _)| *of);
    for (number, filesystem) in filesystems {
        let mut held = Vec::new();
        let first = nameless.partition_point(|(of, _)| of < number);
        let from_there = nameless[first..].iter();
        for (_, inode) in from_there.take_while(|(of, _)| of == number) {
            push(&mut held, inode.clone())?;
        }
        let mut keeping = Keeping {
            objects: &mut record.objects,
            kept,
        };
        let left = filesystem.leave(*number, &held, &mut tree, &mut keeping);
        let left = left.map_err(|why| refused(filesystem, why))?;
        push(&mut record.memory_filesystems, left)?;
    }
    record.memory_inodes = tree.inodes;
    record.memory_names = tree.names;
    record.memory_attributes = tree.attributes;
    Ok(())
}

fn refused(filesystem: &Tmpfs, why: Errno) -> Errno {
    let what = match why {
        Errno::ENOMEM => return why,
        Errno::EBUSY => "somebody is changing it",
        _ => "it cannot go on",
    };
    let (kind, dev) = (filesystem.name(), filesystem.dev());
    programs::refused(&format_args!(
        "files: {kind} {}:{}: {what}",
        dev.major, dev.minor
    ));
    why
}

/// Where the pages of files go.
struct Keeping<'a> {
    objects: &'a mut Vec<Object>,
    kept: &'a mut Kept,
}

impl Keeper for Keeping<'_> {
    fn object_of(&mut self, _: &Arc<dyn Inode>, has_pages: bool) -> Result<u32, Errno> {
        if !has_pages {
            return Ok(0);
        }
        let number = self.objects.last().map_or(0, |last| last.number) + 1;
        let object = Object {
            number,
            contents: Contents::Memory(true),
            len: 0,
        };
        push(self.objects, object)?;
        Ok(number)
    }

    fn keep(&mut self, object: u32, index: u64, page: &Arc<Page>) -> Result<(), Errno> {
        let frame = PhysAddr::from_direct(page.as_ptr() as u64);
        let owner = Owner::Object(object);
        let page = kept::Page::Frame(frame);
        self.kept.add(&owner, index, page, false)?;
        let own = self.objects.last_mut().ok_or(Errno::EIO)?;
        debug_assert_eq!(own.number, object);
        // `fallocate` puts pages after the end of a file, too.
        own.len = (index + 1) * PAGE;
        reschedule_if_needed();
        Ok(())
    }
}

/// The filesystems that the last kernel had in memory. What nobody took from
/// here is gone with this.
#[derive(Default)]
pub struct Arrived(
    /// The numbers rise, as they do in the record.
    Vec<(u32, tmpfs::Arrived)>,
);

impl Arrived {
    /// What an initramfs was unpacked into, under whichever kernel that was.
    pub(super) fn root(&self) -> Option<Arc<Tmpfs>> {
        self.with_dev(ROOT_DEV)
    }

    /// Where the files without a name are.
    pub(super) fn nameless(&self) -> Option<Arc<Tmpfs>> {
        self.with_dev(MEMFD_DEV)
    }

    /// Its number in the record.
    pub(super) fn number_of_nameless(&self) -> Option<u32> {
        let mut all = self.0.iter();
        let own = all.find(|(_, own)| own.filesystem().dev() == MEMFD_DEV);
        own.map(|(number, _)| *number)
    }

    /// That of `/dev`.
    pub(super) fn devices(&self) -> Option<Arc<Tmpfs>> {
        self.with_dev(DEVFS_DEV)
    }

    /// The one that has this number in the record.
    pub(super) fn with_number(&self, number: u32) -> Option<&tmpfs::Arrived> {
        let at = self.0.binary_search_by_key(&number, |(own, _)| *own);
        Some(&self.0[at.ok()?].1)
    }

    pub(crate) fn with_dev(&self, dev: Dev) -> Option<Arc<Tmpfs>> {
        let mut all = self.0.iter().map(|(_, arrived)| arrived.filesystem());
        all.find(|filesystem| filesystem.dev() == dev).cloned()
    }
}

/// Builds the filesystems that `record` has in memory, and takes them out of
/// it. `own` gives the files a reference of their own to each page.
pub fn arrive(record: &mut Record, own: Own<'_>) -> Result<Arrived, Error> {
    let tree = Tree {
        inodes: mem::take(&mut record.memory_inodes),
        names: mem::take(&mut record.memory_names),
        attributes: mem::take(&mut record.memory_attributes),
    };
    let (start, free) = (time::now(), mm::stats().free_bytes);
    let mut all = Vec::new();
    for filesystem in mem::take(&mut record.memory_filesystems) {
        let arrived = build(&filesystem, &tree, record, own).map_err(|why| Error {
            part: "files in memory",
            why,
        })?;
        push(&mut all, (filesystem.number, arrived)).map_err(|_| Error {
            part: "files in memory",
            why: Why::NoMemory,
        })?;
    }
    let inodes = tree.inodes.iter().flat_map(|section| &section.inodes);
    let of_files: BTreeSet<_> = inodes.filter_map(|at| object_of(&at.node)).collect();
    // What is left is that of programs.
    record.objects.retain(|at| !of_files.contains(&at.number));
    record.runs.retain(|at| match at.owner {
        Owner::Object(number) => !of_files.contains(&number),
        Owner::Space(_) => true,
    });
    let of_files = of_files.len();
    if of_files != 0 {
        let took = time::now().saturating_duration_since(start);
        let used = free.saturating_sub(mm::stats().free_bytes);
        log!(
            Info,
            "Epitaph goes on with {of_files} files in memory, made in {} us and {} KiB",
            took.as_micros(),
            used / 1024
        );
    }
    Ok(Arrived(all))
}

fn build(
    filesystem: &MemoryFilesystem,
    tree: &Tree,
    record: &Record,
    own: Own<'_>,
) -> Result<tmpfs::Arrived, Why> {
    let arrived = tmpfs::Arrived::build(filesystem, tree, Arc::new(Kernel)).map_err(Why::Value)?;
    let sections = tree.inodes_of(filesystem.number).iter();
    for inode in sections.flat_map(|section| &section.inodes) {
        let Some(object) = object_of(&inode.node) else {
            continue;
        };
        for run in record.runs_of(Owner::Object(object)).flatten() {
            for within in 0..run.count.into() {
                let frame = PhysAddr::from_pfn((run.frame + within) as usize);
                own(frame, Kind::Shared);
                // SAFETY: that was for this one.
                let page = unsafe { page_at(frame) };
                if !arrived.give(inode.inode, run.page + within, page) {
                    return Err(Why::Value("a page that is there twice"));
                }
                reschedule_if_needed();
            }
        }
    }
    Ok(arrived)
}

/// The page at `frame`.
///
/// # Safety
///
/// The frame is allocated, and the caller has a reference to it that nobody
/// else gives back.
unsafe fn page_at(frame: PhysAddr) -> Page {
    let start = frame.to_virt().as_ptr();
    let start = NonNull::new(start).expect("the direct map is not at 0");
    // SAFETY: the heap has a whole frame for each page, which it frees by
    // giving back a reference, and the caller has one for it.
    unsafe { Page::from_raw(start) }
}

/// The object with the pages of a file.
fn object_of(node: &MemoryNode) -> Option<u32> {
    match node {
        MemoryNode::File(file) => (file.object != 0).then_some(file.object),
        MemoryNode::Directory(_)
        | MemoryNode::Link(_)
        | MemoryNode::CharDevice(_)
        | MemoryNode::BlockDevice(_)
        | MemoryNode::Fifo
        | MemoryNode::Socket => None,
    }
}
