//! Going on with an ext4 filesystem that the last kernel left at rest.
//!
//! If the machine loses power before the first change, the next ordinary mount
//! finds what one after an unmount does, and frees the files that have no name.

use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::Ordering;

use ext4::{Filesystem, NoResume, Rest, Unlinked};
use handover::{
    inodes::on_disk,
    parts::{DiskFilesystem, DiskInodes},
};
use vfs::{FileSystem, Inode};

use super::{
    super::mounts::Mount, now, share, source_of, start, Ext4Fs, MountOptions, Node, Source,
};
use crate::{
    block::{BlockDevice, BlockFile},
    cgroup::memory::ForAll,
    fs::resume::may_go_on,
    log,
    sync::Mutex,
};

/// A filesystem of the last kernel, which stays mounted for as long as this is
/// there.
pub struct Resumed {
    /// The files without a name that a program has open. An unmount would wait
    /// for them, so they go first.
    unnamed: Vec<Arc<Node>>,
    fs: Arc<Ext4Fs>,
    /// The number of this filesystem in the record, and what that has of the
    /// inodes on all disks.
    number: u32,
    inodes: Arc<Vec<DiskInodes>>,
    /// Those that were made of the record. If one were changed and then left
    /// memory, the record would give what it was before.
    made: Mutex<Vec<Arc<Node>>>,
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
        // They are in the order of their numbers, as they are in a record.
        let unnamed = &self.unnamed;
        if let Ok(at) = unnamed.binary_search_by_key(&number, |node| node.ino.into()) {
            return Some(unnamed[at].clone());
        }
        let node = self.left(number);
        let node = node.or_else(|| {
            let node = Node::get(self.fs.shared.filesystem(), number.try_into().ok()?);
            node.ok()
        })?;
        (node.metadata().nlink != 0).then_some(node as _)
    }

    /// The same out of the record, if that has it, so that nothing is read.
    fn left(&self, number: u64) -> Option<Arc<Node>> {
        let bytes = on_disk(&self.inodes, self.number, number)?;
        let shared = self.fs.shared.filesystem();
        let ino = number.try_into().ok()?;
        if let Some(node) = shared.nodes.lock().get(&ino) {
            return Some(node.clone());
        }
        let fs = shared.fs.read();
        let raw = fs.inode_from(ino, bytes).ok()?;
        let node = Node::insert(shared, &fs, raw);
        self.made.lock().push(node.clone());
        Some(node)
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

/// Goes on with the filesystem `part` on `device`. The last kernel had `inodes`
/// in memory, some of them of this one.
pub fn one(
    device: Arc<BlockDevice>,
    part: &DiskFilesystem,
    inodes: Arc<Vec<DiskInodes>>,
) -> Result<Resumed, String> {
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
    let resumed = Resumed {
        fs,
        unnamed,
        number: part.number,
        inodes,
        made: Mutex::new(Vec::new()),
    };
    log!(
        Info,
        "Epitaph ext4: {}: going on, with {} open files that have no name",
        resumed.fs.shared.device.name,
        resumed.unnamed.len()
    );
    Ok(resumed)
}

/// Fails, with the reason, unless `device` has a filesystem that was left at
/// `rest`, and nobody used it since.
pub fn is_left_on(device: &Arc<BlockDevice>, rest: Rest) -> Result<(), String> {
    let opened = Filesystem::resume_to_read(source_of(device), rest);
    opened.map(drop).map_err(said)
}

/// The filesystem `part` as it is on `device`, if the disk is as it was left,
/// or why it is not. Writes nothing.
#[inline(never)]
pub(super) fn open(
    device: &Arc<BlockDevice>,
    part: &DiskFilesystem,
) -> Result<Filesystem<Source>, String> {
    may_go_on(device, part)?;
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
