//! Where the slots of a swap file are on its disk.

use alloc::vec::Vec;
use core::ops::Range;

use abi::Errno;

use crate::PAGE;

const SECTOR: u64 = 512;

/// Finds the slots of a swap file in the extents of its bytes, given in order.
///
/// As on Linux, a slot is a page of the disk that the file has whole. Extents
/// that follow each other on the disk count as one, and what one has before its
/// first page of the disk and after its last goes unused, which only blocks
/// smaller than a page leave. The slots are numbered without gaps, so one may
/// be at another place in the file than its number says. Only the first has
/// bytes of the header, and that one holds no page.
pub struct Runs {
    /// The slot that starts each run, and the run's first sector.
    runs: Vec<(u32, u64)>,
    slots: u32,
    /// How many slots the header asks for.
    wanted: u32,
    /// The bytes of the disk that the last extents have.
    last: Range<u64>,
}

impl Runs {
    pub fn new(wanted: u32) -> Self {
        Self {
            runs: Vec::new(),
            slots: 0,
            wanted,
            last: 0..0,
        }
    }

    /// Takes the next extent, `len` bytes from byte `start` of the disk.
    pub fn add(&mut self, start: u64, len: u64) -> Result<(), Errno> {
        if self.last.is_empty() || self.last.end != start {
            self.close()?;
            self.last = start..start;
        }
        self.last.end += len;
        Ok(())
    }

    /// The slot that starts each run, with the run's first sector, and how many
    /// slots there are. `EINVAL` without one that can hold a page.
    pub fn finish(mut self) -> Result<(Vec<(u32, u64)>, u32), Errno> {
        self.close()?;
        match self.slots {
            0 | 1 => Err(Errno::EINVAL),
            slots => Ok((self.runs, slots)),
        }
    }

    fn close(&mut self) -> Result<(), Errno> {
        let page = PAGE as u64;
        let first = self.last.start.div_ceil(page);
        let whole = (self.last.end / page).saturating_sub(first);
        let slots = whole.min(u64::from(self.wanted - self.slots)) as u32;
        if slots != 0 {
            self.runs.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
            self.runs.push((self.slots, first * page / SECTOR));
            self.slots += slots;
        }
        Ok(())
    }
}
