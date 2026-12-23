//! Where data goes that only replaces other data of its file: a write to
//! blocks that hold data already changes nothing of the filesystem.

use alloc::vec::Vec;
use core::ops::Range;

use super::Run;
use crate::Inode;

impl Inode {
    /// Where the logical blocks `ranges`, in order and apart, are if all of
    /// them hold data and the inode alone tells so, as in
    /// [`extents`](Self::extents).
    pub fn written_runs(&self, ranges: &[Range<u64>], within: &Range<u64>) -> Option<Vec<Run>> {
        let extents = self.extents(within)?;
        let mut runs = Vec::with_capacity(ranges.len());
        for range in ranges {
            let mut next = range.start;
            for extent in extents.clone().filter(|extent| !extent.unwritten) {
                let end = (extent.logical + extent.len).min(range.end);
                if extent.logical <= next && next < end {
                    runs.push(Run {
                        logical: next,
                        physical: extent.physical + (next - extent.logical),
                        len: end - next,
                        ..extent
                    });
                    next = end;
                }
            }
            if next < range.end {
                return None;
            }
        }
        Some(runs)
    }
}
