//! `EXT4_IOC_RESIZE_FS`: a mounted filesystem that gets more blocks, as
//! `resize2fs` asks for once the disk or the partition is larger.

use abi::Errno;
use vfs::Result;

use super::{Shared, Without};
use crate::{log, process, sched};

/// How often a step is tried again after a commit, which makes room for it in
/// the journal until others have taken that.
const TRIES: usize = 3;

impl Shared {
    /// Makes the filesystem `blocks` blocks long, a few groups at a time, with
    /// changes and commits going on in between. If it fails on the way, or the
    /// caller is killed, the filesystem stays as large as it is by then.
    pub(super) fn resize(&self, blocks: u64) -> Result<()> {
        let _one = self.resizing.try_lock().ok_or(Errno::EBUSY)?;
        self.writable()?;
        if self.has_errors()? {
            return Err(Errno::EPERM);
        }
        let bytes = blocks.checked_mul(self.block_size);
        if bytes.is_none_or(|bytes| bytes > self.device.bytes()) {
            return Err(Errno::ENOSPC);
        }
        let old = self.fs.read().stats().blocks;
        let grown = self.grow_to(blocks);
        let new = self.fs.read().stats().blocks;
        if new == old {
            return grown;
        }
        log!(
            Info,
            "Epitaph ext4: {} has {new} blocks, {} more",
            self.device.name,
            new - old
        );
        let backups = self.write_backups(old);
        let written = self.with_memory(Without::Waits, || {
            let mut turn = self.turn_to_commit();
            self.commit_in_turn(&mut turn, None)?;
            self.checkpoint()
        });
        grown.and(backups).and(written)
    }

    fn grow_to(&self, blocks: u64) -> Result<()> {
        loop {
            let step = self.fs.read().next_growth(blocks);
            let Some(step) = step.map_err(|err| self.report(err))? else {
                return Ok(());
            };
            if process::signal::is_ending(process::current().process()) {
                return Err(Errno::EINTR);
            }
            let _changing = self.start_change()?;
            self.writable()?;
            // Nobody else needs what lies past the end, so this takes no lock.
            let written = step.write(&self.source());
            written.map_err(|err| self.report(err))?;
            let grow = || self.change(Without::Waits, |fs| fs.grow(&step));
            let mut grown = grow();
            for _ in 0..TRIES {
                if grown != Err(Errno::ENOSPC) {
                    break;
                }
                self.commit_through(None, Without::Waits)?;
                grown = grow();
            }
            grown?;
            sched::reschedule_if_needed();
        }
    }

    /// Brings the backups of the superblock and the group descriptors up to
    /// date for a filesystem that had `old` blocks.
    fn write_backups(&self, old: u64) -> Result<()> {
        let mut backups = self.fs.read().backups_since(old);
        loop {
            let _changing = self.start_change()?;
            let more = self.change(Without::Waits, |fs| {
                let mut next = backups.clone();
                let more = fs.update_backups(&mut next)?;
                Ok(more.then_some(next))
            })?;
            match more {
                Some(next) => backups = next,
                None => return Ok(()),
            }
        }
    }

    /// Whether the filesystem has errors that `e2fsck` has not repaired.
    fn has_errors(&self) -> Result<bool> {
        let found = self.found.has_untold();
        let said = self.fs.read().has_errors();
        said.map(|said| said || found)
            .map_err(|err| self.report(err))
    }
}
