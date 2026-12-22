//! `FITRIM`: telling the disk which blocks are free.
//!
//! The volume keeps the blocks of a step from everybody while the disk
//! discards them, but nobody else waits for that: files change and commits
//! and checkpoints go on. Only who finds too little room without those
//! blocks waits for the step under way, and then has them. So a trim never
//! makes a write fail with `ENOSPC`.

use abi::Errno;
use cairn::Trimming;
use vfs::{Result, TrimRange};

use super::{errno, report, Shared};
use crate::{process::signal, sched};

impl Shared {
    pub(super) fn may_trim(&self) -> Result<()> {
        if !self.device.disk.discards() {
            return Err(Errno::EOPNOTSUPP);
        }
        match self.device.read_only() {
            true => Err(Errno::EROFS),
            false => Ok(()),
        }
    }

    /// Discards the free blocks of `range`, 128 MiB of the disk or less at a
    /// time. Ends with the first error of the disk.
    pub(super) fn trim(&self, range: TrimRange) -> Result<u64> {
        let granularity = u64::from(self.device.disk.discard_granularity());
        let trimming = self
            .volume
            .read()
            .trim(range.start, range.len, range.shortest, granularity);
        let Some(mut trimming) = trimming.map_err(errno)? else {
            return Ok(0);
        };
        while self.trim_step(&mut trimming)? {
            let task = sched::current();
            if task
                .user()
                .is_some_and(|thread| signal::is_ending(thread.process()))
            {
                return Err(Errno::EINTR);
            }
            sched::reschedule_if_needed();
        }
        Ok(trimming.trimmed())
    }

    /// Takes `trimming` a step further; returns whether there may be more.
    fn trim_step(&self, trimming: &mut Trimming) -> Result<bool> {
        let _one = self.trimming.lock();
        // What the volume has as free may differ from what the disk has.
        if self.writes.failed() {
            return Err(Errno::EIO);
        }
        let started = self.volume.write_anyway().start_discards(trimming);
        if !started.map_err(report)? {
            return Ok(false);
        }
        let done = self.writes.end_discards();
        self.volume
            .write_anyway()
            .finish_discards(trimming, done.is_ok());
        done.map(|()| true)
    }
}
