//! `FITRIM`: telling the disk which blocks are free.

use core::sync::atomic::Ordering;

use abi::Errno;
use ext4::{Filesystem, Trimming};
use vfs::{Result, TrimRange};

use super::{spare_blocks, Shared, Source, GIVE_WAY};
use crate::{process, sched};

impl Shared {
    pub(super) fn may_trim(&self) -> Result<()> {
        if !self.device.disk.discards() {
            return Err(Errno::EOPNOTSUPP);
        }
        let fs = self.fs.read();
        match self.noload && fs.has_journal() || fs.needs_recovery() {
            true => Err(Errno::EROFS),
            false => Ok(()),
        }
    }

    /// Discards the free blocks of `range`, a group or less at a time, with
    /// changes and commits going on in between. A discard that the disk
    /// refuses is left out of the bytes returned.
    pub(super) fn trim(&self, range: TrimRange) -> Result<u64> {
        let granularity = u64::from(self.device.disk.discard_granularity());
        let trimming = self
            .fs
            .read()
            .trim(range.start, range.len, range.shortest, granularity);
        let Some(mut trimming) = trimming.map_err(|err| self.report(err))? else {
            return Ok(0);
        };
        while self.trim_step(&mut trimming)? {
            if process::signal::is_ending(process::current().process()) {
                return Err(Errno::EINTR);
            }
            sched::reschedule_if_needed();
        }
        Ok(trimming.trimmed() * self.block_size)
    }

    /// Takes `trimming` a step further; returns whether there may be more.
    /// `committing` keeps every transaction from starting or ending its way
    /// to the disk under it.
    fn trim_step(&self, trimming: &mut Trimming) -> Result<bool> {
        // Most groups have nothing new, which takes no turn to find out.
        let ahead = self
            .fs
            .read()
            .next_trim(trimming)
            .map_err(|err| self.report(err))?;
        let Some(ahead) = ahead else {
            return Ok(false);
        };
        if ahead.blocks() == 0 {
            trimming.pass(&ahead, true);
            return Ok(true);
        }
        if self.commits_waiting.load(Ordering::Relaxed) != 0 {
            sched::sleep(GIVE_WAY);
        }
        let _one = self.turn();
        // What it takes for free may be in use on the disk.
        self.takes_writes()?;
        let source = Source {
            device: self.device.clone(),
            discards: true,
            blamed: None,
        };
        {
            let fs = self.fs.read();
            if !fs.writable() || !self.can_spare(&fs, ahead.blocks()) {
                // Nobody takes a block while this has the filesystem.
                let Some(trim) = fs.next_trim(trimming).map_err(|err| self.report(err))? else {
                    return Ok(false);
                };
                let written = trim.write(&source);
                trimming.pass(&trim, written.is_ok());
                return Ok(true);
            }
        }
        let trim = self
            .fs
            .write()
            .prepare_trim(trimming)
            .map_err(|err| self.report(err))?;
        let Some(trim) = trim else {
            return Ok(false);
        };
        let written = trim.write(&source);
        self.fs
            .write()
            .finish_trim(trimming, trim, written)
            .map_err(|err| self.report(err))?;
        Ok(true)
    }

    /// Whether writers would hardly notice `blocks` free blocks missing.
    /// Those that find none wait for `committing` and try again, but a
    /// change of names looks only once.
    fn can_spare(&self, fs: &Filesystem<Source>, blocks: u64) -> bool {
        let stats = fs.stats();
        let promised = self.reserved.load(Ordering::Relaxed);
        let free = stats.free_blocks - stats.uncommitted_blocks;
        blocks + promised + spare_blocks(&stats) <= free
    }
}
