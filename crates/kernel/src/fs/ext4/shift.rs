//! `fallocate` that moves the rest of a file: `FALLOC_FL_COLLAPSE_RANGE`
//! and `FALLOC_FL_INSERT_RANGE`.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use abi::Errno;
use ext4::Filesystem;
use vfs::{Inode, Result};

use super::{now, Node, Source, Stamps, PAGE};
use crate::process;

impl Node {
    /// Takes `len` bytes at `offset` out of the file, or with `insert` puts
    /// a hole of that size there. One transaction has all of the move.
    pub(super) fn shift(&self, insert: bool, offset: u64, len: u64) -> Result<()> {
        {
            let _io = self.alone();
            self.usage.check_swap()?;
            self.uninline()?;
            if !self.raw.lock().has_extents() {
                return Err(Errno::EOPNOTSUPP);
            }
            let size = self.size();
            let new_size = match insert {
                true if offset < size => size + len,
                false if offset + len < size => size - len,
                _ => return Err(Errno::EINVAL),
            };
            if !(offset | len).is_multiple_of(self.shared.block_size) {
                return Err(Errno::EINVAL);
            }
            if new_size > self.max_file() {
                return Err(Errno::EFBIG);
            }
            // Pages go by their place in the file, and leave the cache and
            // the mappings for it. Clean ones stay so: a store through a
            // mapping faults, and waits for the right to change the file.
            self.write_back()?;
            let _writeback = self.writeback.lock();
            let step = |fs: &mut Filesystem<Source>| {
                self.record_size(fs)?;
                let raw = match insert {
                    true => fs.insert_range(self.ino, offset, len, now()),
                    false => fs.collapse(self.ino, offset, len, now()),
                }?;
                self.stamped(fs, raw, true, Stamps::Both);
                let goes_on = fs.is_unfinished(self.ino);
                if !goes_on {
                    self.size.store(new_size, Ordering::Release);
                }
                Ok(goes_on)
            };
            let moved = offset / PAGE..u64::MAX;
            // The blocks go in several transactions if they are too many for
            // one, and what follows moves in the last.
            let shifted = loop {
                let goes_on = self.shared.change(step);
                // Before a commit gives the blocks to others.
                self.pages.remove(moved.clone());
                if goes_on != Ok(true) {
                    break goes_on;
                }
                self.shared.next_step();
            };
            // Before a store may go on: one to a page that is mapped but not
            // in the cache any more would be lost.
            if let Some(me) = self.me.upgrade() {
                let inode: Arc<dyn Inode> = me;
                process::for_each_mm(|mm| {
                    mm.with(|space| space.file_punched(&inode, moved.clone()));
                });
            }
            self.times.lock().written = None;
            shifted?;
        }
        self.shared.after_change();
        Ok(())
    }
}
