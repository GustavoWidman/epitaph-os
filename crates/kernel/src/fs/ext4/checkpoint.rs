//! `EXT4_IOC_CHECKPOINT`: the journal's log written to its places and
//! emptied, and erased if the caller asks for that, so that no name or
//! content of a removed file is left in it.

use core::sync::atomic::Ordering;

use abi::Errno;
use cred::Capability;
use vfs::{Inode, Result};

use super::{report, Node, Shared, PAGE};
use crate::{
    block::{Op, SECTOR_SIZE},
    process, uaccess,
};

/// `EXT4_IOC_CHECKPOINT_FLAG_*`.
const DISCARD: u32 = 1;
const ZEROOUT: u32 = 2;
const DRY_RUN: u32 = 4;

/// Does what the flags at `arg` say with the journal of the filesystem that
/// `inode` is of.
pub fn checkpoint(inode: &dyn Inode, arg: u64) -> Result<()> {
    let any: &dyn core::any::Any = inode;
    let shared = &any.downcast_ref::<Node>().ok_or(Errno::ENOTTY)?.shared;
    let flags: u32 = uaccess::read(arg)?;
    process::require(Capability::SysAdmin)?;
    let erases = match flags & !DRY_RUN {
        0 => None,
        DISCARD => Some(Op::Discard),
        ZEROOUT => Some(Op::WriteZeroes),
        _ => return Err(Errno::EINVAL),
    };
    if !shared.fs.read().has_journal() {
        return Err(Errno::ENODEV);
    }
    if erases == Some(Op::Discard) && !shared.device.disk.discards() {
        return Err(Errno::EOPNOTSUPP);
    }
    match flags & DRY_RUN {
        0 => shared.empty_log(erases),
        _ => Ok(()),
    }
}

impl Shared {
    fn empty_log(&self, erases: Option<Op>) -> Result<()> {
        // Nothing enters the log before this is through with it.
        let _one = self.turn_to_commit();
        self.is_up()?;
        if self.read_only.load(Ordering::Relaxed) || !self.fs.read().writable() {
            // The log is empty, or the mount leaves it alone.
            return erases.map_or(Ok(()), |_| Err(Errno::EROFS));
        }
        self.commit_in_turn(None)?;
        self.checkpoint()?;
        let Some(op) = erases else {
            return Ok(());
        };
        // The disk has to know that the log is empty before it is.
        self.device.flush()?;
        let log = self.fs.read().log_runs().map_err(report)?;
        let forget = || {
            for &(start, len) in &log {
                let pages = start / PAGE..(start + len).div_ceil(PAGE);
                self.device.cache.forget(pages);
            }
        };
        forget();
        let sectors = log
            .iter()
            .map(|&(start, len)| (start / SECTOR_SIZE, len / SECTOR_SIZE));
        let erased = self.device.erase(op, sectors);
        forget();
        erased.and_then(|()| self.device.flush())
    }
}
