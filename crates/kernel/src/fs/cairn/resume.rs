//! Going on with a volume of Cairn that the last kernel left at rest.
//!
//! If the machine loses power before the first change, the next ordinary mount
//! finds what one after an unmount does, and frees the files that have no name.

use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};

use cairn::{Error, NoResume, Rest, Volume};
use handover::parts::{CairnVolume, DiskFilesystem};
use vfs::{FileSystem, Inode};

use super::{
    check_options,
    disk::{Disk, Writes},
    share, start, CairnFs, Mount, Node,
};
use crate::{
    block::{BlockDevice, BlockFile},
    cgroup::memory::ForAll,
    fs::resume::may_go_on,
    log,
};

/// How many bytes of the leaves of the tree stay in memory while the files
/// without a name are looked for. The rest of the machine is not there yet, so
/// nobody else would have them go.
const MOST_LEAVES: usize = 1 << 20;

/// A volume of the last kernel, which stays mounted for as long as this is
/// there.
pub struct Resumed {
    /// The files without a name that a program has open. An unmount would wait
    /// for them, so they go first.
    unnamed: Vec<Arc<Node>>,
    fs: Arc<CairnFs>,
}

impl Resumed {
    /// Another mount of it.
    pub fn mount(&self) -> Option<Arc<dyn FileSystem>> {
        let shared = Mount::another(self.fs.shared.filesystem())?;
        let root = self.fs.root.clone();
        Some(Arc::new(CairnFs { shared, root }))
    }

    /// The file with this number, whether or not it has a name.
    pub fn inode(&self, number: u64) -> Option<Arc<dyn Inode>> {
        // They are in the order of their numbers, as they are in a record.
        let unnamed = &self.unnamed;
        if let Ok(at) = unnamed.binary_search_by_key(&number, |node| node.id) {
            return Some(unnamed[at].clone());
        }
        let node = Node::get(self.fs.shared.filesystem(), number).ok()?;
        node.is_named().then_some(node as _)
    }
}

#[cfg(feature = "ktest")]
impl Resumed {
    pub fn filesystem(&self) -> &Arc<CairnFs> {
        &self.fs
    }

    /// The files without a name, in the order of the record, for the caller to
    /// keep open.
    pub fn take_unnamed(&mut self) -> Vec<Arc<dyn Inode>> {
        let files = core::mem::take(&mut self.unnamed);
        files.into_iter().map(|node| node as _).collect()
    }
}

/// What the disk of the filesystem `part` is known by, which is `volume`.
pub fn rest_of(part: &DiskFilesystem, volume: &CairnVolume) -> Rest {
    Rest {
        superblock: part.superblock,
        generation: volume.generation,
    }
}

/// Goes on with the filesystem `part` on `device`, which is `volume`.
pub fn one(
    device: Arc<BlockDevice>,
    part: &DiskFilesystem,
    volume: &CairnVolume,
) -> Result<Resumed, String> {
    let claim = BlockFile::open(device, true).map_err(|err| format!("it is in use: {err:?}"))?;
    check_options(&part.options.0).map_err(|_| "its options are not known".to_string())?;
    let _for_all = ForAll::begin();
    let opened = open(&claim.device, part, volume)?;
    let shared = share(opened, claim, part.source.0.clone(), part.is_read_only);
    shared.synchrony.mounted(part.synchrony);
    // Before the flusher is there, which frees what nobody holds.
    let mut unnamed = Vec::with_capacity(volume.unnamed.len());
    for file in &volume.unnamed {
        let node = Node::get(&shared, file.inode)
            .map_err(|err| format!("inode {} cannot be read: {err:?}", file.inode))?;
        node.set_linkable(file.is_linkable);
        shared.orphans.lock().insert(node.id);
        unnamed.push(node);
        let leaves = shared.volume.read().memory();
        if leaves > MOST_LEAVES {
            shared.volume.drop_leaves();
        }
    }
    let fs = start(shared).map_err(|err| format!("it does not start: {err:?}"))?;
    let resumed = Resumed { fs, unnamed };
    log!(
        Info,
        "Epitaph cairn: {}: going on, with {} open files that have no name",
        resumed.fs.shared.device.name,
        resumed.unnamed.len()
    );
    Ok(resumed)
}

/// Fails, with the reason, unless `device` has a volume that was left at `rest`,
/// and nobody used it since.
pub fn is_left_on(device: &Arc<BlockDevice>, rest: Rest) -> Result<(), String> {
    Volume::is_left_at(&mut disk_of(device)?, rest).map_err(said)
}

/// The volume as it is on `device`, if the disk is as it was left, or why it is
/// not. Writes nothing.
#[inline(never)]
fn open(
    device: &Arc<BlockDevice>,
    part: &DiskFilesystem,
    volume: &CairnVolume,
) -> Result<Volume<Disk>, String> {
    may_go_on(device, part)?;
    let mut held = Vec::with_capacity(volume.unnamed.len());
    held.extend(volume.unnamed.iter().map(|file| file.inode));
    // The last kernel had room for the index, and knew what this one needs.
    let rest = rest_of(part, volume);
    Volume::resume(disk_of(device)?, rest, &held, usize::MAX).map_err(said)
}

fn disk_of(device: &Arc<BlockDevice>) -> Result<Disk, String> {
    let writes = Writes::new(device.clone());
    writes
        .map(Disk)
        .map_err(|err| format!("no memory: {err:?}"))
}

fn said(why: NoResume) -> String {
    match why {
        NoResume::Unusable(Error::Memory) => "there is no memory for its index".to_string(),
        NoResume::Unusable(err) => format!("the disk cannot be used: {err:?}"),
        NoResume::Changed => "the disk is not as it was left".to_string(),
        NoResume::Held(id) => format!("inode {id} is not the file that a program has open"),
    }
}
