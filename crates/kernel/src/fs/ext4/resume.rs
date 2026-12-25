//! Going on with the filesystems that the last kernel left at rest, before
//! anything is mounted. A mount of one of their disks, such as the root's, then
//! finds it in use by that same filesystem.
//!
//! Nothing is written: a disk stays at rest until the first change. If the
//! machine loses power before that, the next ordinary mount finds what one
//! after an unmount does, and frees the files that have no name.

use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::Ordering;

use ext4::{Filesystem, NoResume, Rest, Unlinked};
use handover::{parts::DiskFilesystem, Record};
use vfs::{FileSystem, Inode};

use super::{
    super::mounts::Mount, now, share, source_of, start, Ext4Fs, MountOptions, Node, Source,
};
use crate::{
    block::{self, known, BlockDevice, BlockFile},
    cgroup::memory::ForAll,
    fail,
    kexec::programs::pages_to_mount,
    log,
    mm::{self, PAGE_SIZE},
};

/// A filesystem of the last kernel, which stays mounted for as long as this is
/// there.
pub struct Resumed {
    /// The files without a name that a program has open. An unmount would wait
    /// for them, so they go first.
    unnamed: Vec<Arc<Node>>,
    fs: Arc<Ext4Fs>,
}

impl Resumed {
    /// Another mount of it.
    pub fn mount(&self) -> Option<Arc<dyn FileSystem>> {
        let shared = Mount::another(self.fs.shared.filesystem())?;
        let root = self.fs.root.clone();
        Some(Arc::new(Ext4Fs { shared, root }))
    }

    /// The file with this number, whether or not it has a name.
    pub fn inode(&self, number: u64) -> Option<Arc<dyn Inode>> {
        let mut unnamed = self.unnamed.iter();
        if let Some(node) = unnamed.find(|node| u64::from(node.ino) == number) {
            return Some(node.clone());
        }
        let node = Node::get(self.fs.shared.filesystem(), number.try_into().ok()?);
        let node = node.ok()?;
        (node.metadata().nlink != 0).then_some(node as _)
    }
}

#[cfg(feature = "ktest")]
impl Resumed {
    pub fn filesystem(&self) -> &Arc<Ext4Fs> {
        &self.fs
    }

    /// The files without a name, in the order of the record, for the caller to
    /// keep open.
    pub fn take_unnamed(&mut self) -> Vec<Arc<dyn vfs::Inode>> {
        let files = core::mem::take(&mut self.unnamed);
        files.into_iter().map(|node| node as _).collect()
    }
}

/// Goes on with all filesystems in `record`, of which each comes before those
/// that it is on, and returns them with their numbers. There is no way back:
/// if that fails, the machine stops with the reason, and its disks are at
/// rest.
pub fn all(record: &Record) -> Vec<(u32, Resumed)> {
    let free = mm::stats().free_bytes;
    let lower_first = record.disk_filesystems.iter().rev();
    let resumed = lower_first.map(|part| {
        let resumed = known::find(part).and_then(|device| one(device, part));
        let resumed = resumed.unwrap_or_else(|why| {
            let disk = name_of(part);
            fail(format_args!("cannot go on with the files of {disk}: {why}"))
        });
        (part.number, resumed)
    });
    let resumed: Vec<_> = resumed.collect();
    known::all_are_found();
    if !resumed.is_empty() {
        let took = free.saturating_sub(mm::stats().free_bytes);
        log!(
            Info,
            "Epitaph goes on with {} filesystems, in {} of {} KiB",
            resumed.len(),
            took / 1024,
            pages_to_mount(record) * PAGE_SIZE as u64 / 1024
        );
    }
    resumed
}

/// The name of the disk or partition of `part`.
fn name_of(part: &DiskFilesystem) -> String {
    let disk = String::from_utf8_lossy(&part.disk.0);
    match part.partition {
        0 => disk.into(),
        number => block::partition_name(&disk, number),
    }
}

/// Fails, with the reason, unless `device` has a filesystem of `len` bytes that
/// was left at `rest`, and nobody used it since. It may have room for more.
pub(crate) fn is_left_on(device: &Arc<BlockDevice>, len: u64, rest: Rest) -> Result<(), String> {
    has_room(device, len)?;
    let opened = Filesystem::resume_to_read(source_of(device), rest);
    opened.map(drop).map_err(said)
}

fn has_room(device: &BlockDevice, len: u64) -> Result<(), String> {
    match device.bytes() {
        bytes if bytes < len => Err(format!("the disk has {bytes} bytes, not {len}")),
        _ => Ok(()),
    }
}

/// Goes on with the filesystem `part` on `device`.
pub fn one(device: Arc<BlockDevice>, part: &DiskFilesystem) -> Result<Resumed, String> {
    let claim = BlockFile::open(device, true).map_err(|err| format!("it is in use: {err:?}"))?;
    let options = MountOptions::parse(&part.options.0);
    let options = options.map_err(|_| "its options are not known".to_string())?;
    let _for_all = ForAll::begin();
    let fs = open(&claim.device, part)?;
    let raws = part
        .unnamed
        .iter()
        .map(|file| fs.unlinked_inode(file.inode));
    let raws: Result<Vec<_>, _> = raws.collect();
    let raws = raws.map_err(unreadable)?;
    let source = part.source.0.clone();
    let shared = share(fs, claim, source, part.is_read_only, options);
    shared.synchrony.mounted(part.synchrony);
    if part.is_frozen {
        shared.freezing.go_on_frozen();
    }
    // Before the flusher is there, which frees what nobody holds.
    let mut unnamed = Vec::with_capacity(raws.len());
    for (file, raw) in part.unnamed.iter().zip(raws) {
        let node = Node::insert(&shared, &shared.fs.read(), raw);
        node.linkable.store(file.is_linkable, Ordering::Relaxed);
        shared.orphans.lock().insert(node.ino);
        unnamed.push(node);
    }
    let fs = start(shared).map_err(|err| format!("it does not start: {err:?}"))?;
    let resumed = Resumed { fs, unnamed };
    log!(
        Info,
        "Epitaph ext4: {}: going on, with {} open files that have no name",
        resumed.fs.shared.device.name,
        resumed.unnamed.len()
    );
    Ok(resumed)
}

/// The filesystem `part` as it is on `device`, if the disk is as it was left,
/// or why it is not. Writes nothing.
#[inline(never)]
pub(super) fn open(
    device: &Arc<BlockDevice>,
    part: &DiskFilesystem,
) -> Result<Filesystem<Source>, String> {
    has_room(device, part.len)?;
    // `BLKROSET` does not stop a filesystem that is mounted.
    if !device.takes_writes() && !part.is_read_only {
        return Err("the disk cannot be written".to_string());
    }
    let rest = Rest {
        superblock: part.superblock,
        sequence: part.sequence,
    };
    let source = source_of(device);
    let opened = match part.is_read_only {
        true => Filesystem::resume_to_read(source, rest),
        false => {
            let held = part.unnamed.iter().map(|file| Unlinked {
                ino: file.inode,
                generation: file.generation,
            });
            Filesystem::resume(source, now(), rest, &held.collect::<Vec<_>>())
        }
    };
    opened.map_err(said)
}

fn said(why: NoResume) -> String {
    match why {
        NoResume::Unusable(err) => unreadable(err),
        NoResume::Changed => "the disk is not as it was left".to_string(),
        NoResume::Held(ino) => format!("inode {ino} is not the file that a program has open"),
    }
}

fn unreadable(err: ext4::Error) -> String {
    format!("the disk cannot be used: {err}")
}
