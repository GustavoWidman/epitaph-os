//! A checkpoint while the volume changes.
//!
//! [`Volume::begin_checkpoint`] writes the changed nodes and bitmaps to free
//! places and makes a [`Saving`] of what is left, which waits for the disk:
//! data for blocks of files and the superblock. [`Saving::write`] needs no
//! volume for that. [`Volume::end_checkpoint`] has the volume go on from the
//! new root.
//!
//! Between the first and the last the disk may still have the root before.
//! So the blocks that the new one sets free stay taken, and nothing goes to
//! the log, whose next record follows the new root. A change that needs one
//! or the other ends the checkpoint first.

use core::sync::atomic::{AtomicU8, Ordering};

use super::*;

const WAITING: u8 = 0;
const UNDER_WAY: u8 = 1;
const DURABLE: u8 = 2;
const FAILED: u8 = 3;

/// What a checkpoint has yet to write.
pub struct Saving<B> {
    /// Data that the new root has in its blocks.
    pub(super) pages: Pages<B>,
    /// Whether that waits for a record which no flush has made durable yet.
    pub(super) needs_flush: bool,
    /// The superblock that is written first, and what both get.
    pub(super) slot: u32,
    pub(super) header: Vec<u8>,
    state: AtomicU8,
}

impl<B: Block> Saving<B> {
    pub(super) fn new(pages: Pages<B>, needs_flush: bool, slot: u32, header: Vec<u8>) -> Self {
        Self {
            pages,
            needs_flush,
            slot,
            header,
            state: AtomicU8::new(WAITING),
        }
    }

    /// Has the new root durable when it returns. Only the first caller writes
    /// something. If two did, one could still write this superblock when the
    /// other is at the next. So all others wait for the first.
    pub fn write(&self, disk: &mut impl Device<Block = B>) -> Result<()> {
        if self.begin() {
            let result = self.send(disk);
            self.end(result.is_ok());
            disk.wake();
            return result;
        }
        disk.wait_until(&|| self.state.load(Ordering::Acquire) > UNDER_WAY);
        match self.is_durable() {
            true => Ok(()),
            false => Err(Error::Io),
        }
    }

    /// Whether the caller is the one to write it.
    pub(super) fn begin(&self) -> bool {
        let order = (Ordering::Acquire, Ordering::Relaxed);
        self.state
            .compare_exchange(WAITING, UNDER_WAY, order.0, order.1)
            .is_ok()
    }

    pub(super) fn send(&self, disk: &mut impl Device<Block = B>) -> Result<()> {
        // A new root can commit fresh blocks directly. Only in-place writes
        // need a durable log to repair the old root after a cut.
        if self.needs_flush {
            disk.flush()?;
        }
        self.pages.write(disk)?;
        disk.flush()?;
        disk.write(self.slot, &self.header)?;
        disk.flush()
    }

    pub(super) fn end(&self, is_durable: bool) {
        let state = if is_durable { DURABLE } else { FAILED };
        self.state.store(state, Ordering::Release);
    }

    pub(super) fn is_durable(&self) -> bool {
        self.state.load(Ordering::Acquire) == DURABLE
    }
}
