//! What ext4 needs to come [to rest](crate::fs::rest) before another kernel
//! takes the machine.

use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::Ordering;

use abi::Errno;
use handover::{
    parts::{DiskFilesystem, UnnamedFile},
    Record, Why,
};
use vfs::Dev;

use super::{mounted, report, resume, Shared, Without, ROOT_INO};
use crate::{
    block::BlockDevice,
    fs::rest::{part_on, CanRest, Left},
    kexec::memory::{bytes_of, list_of},
};

/// The filesystems that have their disks.
pub(in crate::fs) fn in_use() -> impl Iterator<Item = Arc<dyn CanRest>> {
    let all = mounted().into_iter();
    let all = all.filter(|shared| !shared.mounts.is_gone());
    all.map(|shared| shared as _)
}

/// Adds the inodes of the files that `record` names to it, so that the next
/// kernel reads none of them. The filesystems `on_disks` are at rest, and are
/// there with their numbers, which rise.
pub(in crate::fs) fn leave_inodes(
    on_disks: &[(Dev, u32)],
    record: &mut Record,
) -> Result<(), Errno> {
    let files = record.files_on_disks().map_err(|_| Errno::ENOMEM)?;
    let all = mounted();
    for (dev, number) in on_disks {
        let mut all = all.iter().filter(|shared| !shared.mounts.is_gone());
        let Some(shared) = all.find(|shared| shared.device.dev == *dev) else {
            continue;
        };
        let first = files.partition_point(|(own, _)| own < number);
        let own = files[first..].iter().take_while(|(own, _)| own == number);
        let inodes = own.filter_map(|(_, inode)| {
            let bytes = shared.left_of(*inode).transpose()?;
            Some(bytes.map(|bytes| (*inode, bytes)))
        });
        let added = record.add_disk_inodes(*number, inodes);
        added.map_err(|_| Errno::ENOMEM)?;
    }
    Ok(())
}

/// Nothing here waits for memory: programs stand still, so none of them gives
/// any back, and whoever asked for the start may ask again.
impl CanRest for Shared {
    fn device(&self) -> &Arc<BlockDevice> {
        &self.device
    }

    fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Relaxed)
    }

    fn is_frozen(&self) -> bool {
        self.freezing.is_frozen()
    }

    /// The journal may have the changes of hours, as nothing but a full one has
    /// it bring them to their places.
    fn write_ahead(&self) -> Result<(), Errno> {
        self.sync(Without::Fails)?;
        if self.is_read_only() || self.is_frozen() {
            return Ok(());
        }
        let _one = self.turn_to_commit();
        match self.fs.takes_changes() {
            true => self.checkpoint(),
            false => Ok(()),
        }
    }

    fn why_no_rest(&self) -> Option<String> {
        if self.is_down() {
            return Some("is shut down until its next mount".to_string());
        }
        if self.noload {
            return Some("is mounted with noload".to_string());
        }
        if self.takes_no_changes() {
            return Some(FAILED.to_string());
        }
        let lossy = {
            let nodes = self.nodes.lock();
            let mut lossy = nodes.values().filter(|node| node.lost.is_untold());
            lossy.next().map(|node| node.ino)
        };
        let name = self.name_of(lossy?);
        Some(format!("{name} lost data, which no fsync has told of yet"))
    }

    fn freeze(&self) -> Result<(), Errno> {
        self.freeze(Without::Fails)
    }

    fn thaw(&self) -> Result<(), Errno> {
        self.thaw()
    }

    fn leave(&self, is_frozen: bool) -> Result<Left, String> {
        // It may have found damage since it was asked.
        if self.takes_no_changes() {
            return Err(FAILED.to_string());
        }
        let checked = self.fs.read().check_rest().map_err(report);
        let known = checked.map_err(|_| "is not at rest on its disk")?;
        let part = self.part(known, is_frozen);
        let part = part.map_err(|err| format!("has no place in a record: {err:?}"))?;
        // As the next kernel will. It could not go back.
        resume::open(&self.device, &part)?;
        Ok(part.into())
    }
}

const FAILED: &str = "failed, and takes no changes";

impl Shared {
    /// Whether the disk or damage ended the changes to what was mounted to
    /// write.
    fn takes_no_changes(&self) -> bool {
        let has_ended = !self.fs.takes_changes() || self.found.has_ended();
        has_ended && !self.read_only.load(Ordering::Relaxed)
    }

    /// What the disk has of `inode`, if that is in memory and has a name. The
    /// next kernel reads any other one itself.
    fn left_of(&self, inode: u64) -> Result<Option<Vec<u8>>, Why> {
        let node = inode.try_into().ok();
        let node = node.and_then(|ino: u32| self.nodes.lock().get(&ino).cloned());
        let raw = node.map(|node| node.raw()).filter(|raw| raw.links != 0);
        let bytes = raw.map(|raw| self.fs.read().bytes_of(&raw)).transpose();
        match bytes {
            Err(::ext4::Error::NoMemory) => Err(Why::NoMemory),
            bytes => Ok(bytes.unwrap_or_default()),
        }
    }

    /// What the next kernel needs to go on with this filesystem, whose disk is
    /// known by `known`. A program froze it if it `is_frozen`.
    fn part(&self, known: ::ext4::Rest, is_frozen: bool) -> Result<DiskFilesystem, Errno> {
        let orphans = self.fs.read().orphans();
        let mut unnamed = list_of(orphans.len())?;
        {
            let nodes = self.nodes.lock();
            for ino in orphans {
                let node = nodes.get(&ino).ok_or(Errno::EIO)?;
                unnamed.push(UnnamedFile {
                    inode: ino,
                    generation: node.raw.lock().generation,
                    is_linkable: node.linkable.load(Ordering::Relaxed),
                });
            }
        }
        unnamed.sort_unstable_by_key(|file| file.inode);
        Ok(DiskFilesystem {
            superblock: known.superblock,
            sequence: known.sequence,
            is_read_only: self.read_only.load(Ordering::Relaxed),
            is_frozen,
            synchrony: self.synchrony.get(),
            source: bytes_of(&self.source)?,
            options: bytes_of(self.all_options().as_bytes())?,
            unnamed,
            ..part_on(&self.device)?
        })
    }

    /// A name of the file `ino` from the root of the filesystem, as far as
    /// the names in memory go.
    fn name_of(&self, ino: u32) -> String {
        /// Longer paths have their end only.
        const MOST: usize = 64;
        let directories: Vec<_> = {
            let nodes = self.nodes.lock();
            let directories = nodes.values().filter(|node| node.directory);
            directories.cloned().collect()
        };
        let above = |below: u32| {
            directories.iter().find_map(|node| {
                let names = node.names.lock();
                let mut named = names.iter().filter(|(_, ino)| **ino == Some(below));
                named.next().map(|(name, _)| (node.ino, name.to_vec()))
            })
        };
        let mut parts = Vec::new();
        let mut at = ino;
        while at != ROOT_INO && parts.len() < MOST {
            let Some((directory, name)) = above(at) else {
                break;
            };
            parts.push(String::from_utf8_lossy(&name).escape_debug().to_string());
            at = directory;
        }
        parts.reverse();
        match parts.is_empty() {
            true => format!("the file with inode {ino}"),
            false => parts.join("/"),
        }
    }
}

#[cfg(feature = "ktest")]
impl super::Ext4Fs {
    /// Writes out and freezes as before a start, and returns what each came to.
    pub fn come_to_rest(&self) -> [Result<(), Errno>; 2] {
        let shared: &dyn CanRest = &*self.shared;
        [shared.write_ahead(), shared.freeze()]
    }

    /// Whether the next kernel gets every inode in memory that has a name, each
    /// as the disk at rest has it.
    pub fn leaves_inodes_of_disk(&self) -> bool {
        let shared = &self.shared;
        let nodes: Vec<_> = shared.nodes.lock().values().cloned().collect();
        let mut named = nodes.iter().filter(|node| node.raw().links != 0);
        named.all(|node| {
            let bytes = shared.left_of(node.ino.into()).ok().flatten();
            let fs = shared.fs.read();
            let left = bytes.and_then(|bytes| fs.inode_from(node.ino, &bytes).ok());
            left.is_some() && left == fs.inode(node.ino).ok()
        })
    }
}
