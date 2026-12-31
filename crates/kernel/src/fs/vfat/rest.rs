//! What a FAT volume needs to come [to rest](crate::fs::rest) before another
//! kernel takes the machine.
//!
//! It has no inode numbers on its disk, so the next kernel gets those of all
//! files that are in memory. A file that was removed while a program has it open
//! is not on the disk either, and stands in the way.

use alloc::{
    format,
    string::{String, ToString},
    sync::{Arc, Weak},
};

use abi::Errno;
use fat::Rest;
use handover::parts::{DiskFilesystem, FatVolume, NumberedFile};

use super::{errno, resume, OnDisk, Volume, MOUNTED};
use crate::{
    block::BlockDevice,
    fs::rest::{part_on, CanRest, Left},
    kexec::memory::{bytes_of, list_of},
};

/// The volumes that have their disks.
pub(in crate::fs) fn in_use() -> impl Iterator<Item = Arc<dyn CanRest>> {
    let all: alloc::vec::Vec<_> = {
        let mounted = MOUNTED.lock();
        mounted.iter().filter_map(Weak::upgrade).collect()
    };
    let all = all.into_iter().filter(|volume| !volume.mounts.is_gone());
    all.map(|volume| volume as _)
}

impl CanRest for Volume {
    fn device(&self) -> &Arc<BlockDevice> {
        &self.device
    }

    fn is_read_only(&self) -> bool {
        OnDisk::is_read_only(self)
    }

    fn is_frozen(&self) -> bool {
        false
    }

    fn write_ahead(&self) -> Result<(), Errno> {
        let is_open = self.is_open.lock();
        match *is_open && !OnDisk::is_read_only(self) {
            true => self.save(),
            false => Ok(()),
        }
    }

    fn why_no_rest(&self) -> Option<String> {
        let mut state = self.root.shared.state.lock();
        if state.reap(false).is_err() {
            return Some("cannot free a removed file".to_string());
        }
        match state.unlinked.len() {
            0 if self.root.shared.has_untold_loss() => {
                Some("lost data of a file, which no fsync has told of yet".to_string())
            }
            0 => None,
            1 => Some("a removed file is still open".to_string()),
            count => Some(format!("{count} removed files are still open")),
        }
    }

    fn freeze(&self) -> Result<(), Errno> {
        // No program is there to store any more.
        self.root.shared.save()?;
        let mut state = self.root.shared.state.lock();
        state.fs.rest().map(drop).map_err(errno)
    }

    /// The next change ends the rest by itself.
    fn thaw(&self) -> Result<(), Errno> {
        Ok(())
    }

    fn leave(&self, _: bool) -> Result<Left, String> {
        if !self.root.shared.unsaved.is_empty() {
            return Err("has pages that are not on its disk".to_string());
        }
        let known = self.root.shared.state.lock().fs.check_rest();
        let known = known.map_err(|_| "is not at rest on its disk")?;
        let part = self.part(known);
        let part = part.map_err(|err| format!("has no place in a record: {err:?}"))?;
        let files = part.fat.as_ref().map_or(0, |fat| fat.files.len());
        if files > FatVolume::MOST {
            return Err(format!(
                "has {files} files in memory, of which a record takes {}",
                FatVolume::MOST
            ));
        }
        // From the disk, and as the next kernel will. It could not go back.
        self.device.cache.drop_unused();
        resume::open(&self.device, &part)?;
        Ok(part.into())
    }
}

impl Volume {
    /// What the next kernel needs to go on with this volume, whose disk is known
    /// by `known`.
    fn part(&self, known: Rest) -> Result<DiskFilesystem, Errno> {
        let shared = &self.root.shared;
        let state = shared.state.lock();
        let mut files = list_of(state.slots.len())?;
        let in_memory = state.slots.iter();
        let in_memory = in_memory.filter(|(_, slot)| slot.node.strong_count() > 0);
        files.extend(in_memory.map(|(position, slot)| NumberedFile {
            position: *position,
            inode: slot.ino,
        }));
        let table = u32::try_from(state.fs.table_bytes()).map_err(|_| Errno::EFBIG)?;
        Ok(DiskFilesystem {
            superblock: known.boot,
            sequence: known.table,
            is_read_only: shared.read_only(),
            synchrony: shared.synchrony.get(),
            source: bytes_of(&self.source)?,
            options: bytes_of(shared.opts.text().as_bytes())?,
            fat: Some(FatVolume {
                table,
                last_inode: state.next,
                files,
            }),
            ..part_on(&self.device)?
        })
    }
}
