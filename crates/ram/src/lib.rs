//! Where a machine has RAM, for an array with an entry for each of its frames.
//! Boards leave holes of terabytes in between, for which the array has no room.

#![no_std]

use core::{cmp::Reverse, ops::Range};

/// Room for the memory of a few sockets.
const MOST: usize = 8;

/// A hole of up to this many frames, 4 GiB, is part of a run: the array has
/// 16 MiB for it at most, and a machine with nothing but the hole below 4 GiB
/// has one run, which is found at once.
const NARROW: usize = 1 << 20;

/// Frames without a wide hole. The entry of the first one is at `index`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Run {
    first: usize,
    len: usize,
    index: usize,
}

impl Run {
    const NONE: Self = Self {
        first: 0,
        len: 0,
        index: 0,
    };

    fn end(&self) -> usize {
        self.first + self.len
    }
}

/// The runs, the longest one first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Runs {
    runs: [Run; MOST],
    count: usize,
}

impl Runs {
    pub const NONE: Self = Self {
        runs: [Run::NONE; MOST],
        count: 0,
    };

    /// The runs of the frames in `ranges`, which come in any order and may
    /// overlap.
    pub fn of(ranges: impl Iterator<Item = Range<usize>> + Clone) -> Self {
        let ranges = ranges.filter(|range| !range.is_empty());
        let mut found = [Run::NONE; MOST + 1];
        let mut count = 0;
        let mut from = 0;
        // The first frame from `from` on begins the next run.
        while let Some(first) = ranges
            .clone()
            .filter(|range| range.end > from)
            .map(|range| range.start.max(from))
            .min()
        {
            let mut end = first;
            while let Some(next) = ranges
                .clone()
                .filter(|range| range.start <= end + NARROW && range.end > end)
                .map(|range| range.end)
                .max()
            {
                end = next;
            }
            found[count] = Run {
                first,
                len: end - first,
                index: 0,
            };
            count += 1;
            from = end;
            if count > MOST {
                join_nearest(&mut found);
                count -= 1;
            }
        }
        let mut runs = Self::NONE;
        runs.runs.copy_from_slice(&found[..MOST]);
        runs.count = count;
        runs.runs[..count].sort_unstable_by_key(|run| Reverse(run.len));
        let mut index = 0;
        for run in &mut runs.runs[..count] {
            run.index = index;
            index += run.len;
        }
        runs
    }

    /// How many entries the array has.
    pub fn frames(&self) -> usize {
        self.runs[..self.count].iter().map(|run| run.len).sum()
    }

    /// The entry of `frame`, below [`Self::frames`], if it is in a run.
    #[inline]
    pub fn index(&self, frame: usize) -> Option<usize> {
        self.runs[..self.count].iter().find_map(|run| {
            let at = frame.wrapping_sub(run.first);
            (at < run.len).then(|| run.index + at)
        })
    }
}

/// Makes one of the two runs with the narrowest hole between them. All are
/// there, in order.
fn join_nearest(found: &mut [Run; MOST + 1]) {
    let hole = |at: &usize| found[at + 1].first - found[*at].end();
    let at = (0..MOST).min_by_key(hole).unwrap_or(0);
    found[at].len = found[at + 1].end() - found[at].first;
    found.copy_within(at + 2.., at + 1);
    found[MOST] = Run::NONE;
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: usize = 1 << 18;
    const TIB: usize = 1 << 28;

    fn runs(ranges: &[Range<usize>]) -> Runs {
        let runs = Runs::of(ranges.iter().cloned());
        // Each frame has an entry of its own, and all of them fit.
        let mut ends = [0; MOST];
        for (end, run) in ends.iter_mut().zip(&runs.runs[..runs.count]) {
            assert_eq!(runs.index(run.first), Some(run.index));
            *end = runs.index(run.end() - 1).unwrap() + 1;
        }
        assert_eq!(ends.into_iter().max(), Some(runs.frames()));
        for range in ranges.iter().filter(|range| !range.is_empty()) {
            assert!(runs.index(range.start).is_some(), "{range:x?}");
            assert!(runs.index(range.end - 1).is_some(), "{range:x?}");
        }
        runs
    }

    #[test]
    fn a_pc_has_one_run() {
        // The hole of the VGA card, and that below 4 GiB.
        let runs = runs(&[0x100..2 * GIB, 0..0xa0, 4 * GIB..6 * GIB]);
        assert_eq!((runs.count, runs.frames()), (1, 6 * GIB));
        assert_eq!(runs.index(5 * GIB), Some(5 * GIB));
        assert_eq!(runs.index(6 * GIB), None);
    }

    #[test]
    fn a_wide_hole_takes_no_entries() {
        // RAM as an Ampere Altra has it: at 2 GiB, and the rest at 8 TiB.
        let runs = runs(&[2 * GIB..4 * GIB, 8 * TIB..8 * TIB + 126 * GIB]);
        assert_eq!((runs.count, runs.frames()), (2, 128 * GIB));
        assert_eq!(runs.index(8 * TIB), Some(0));
        assert_eq!(runs.index(2 * GIB), Some(126 * GIB));
        assert_eq!(runs.index(2 * GIB - 1), None);
        assert_eq!(runs.index(4 * GIB), None);
        assert_eq!(runs.index(8 * TIB - 1), None);
    }

    #[test]
    fn any_order_and_overlaps() {
        let runs = runs(&[
            7 * TIB..7 * TIB + 3,
            10..20,
            15..40,
            5..5,
            0..12,
            7 * TIB + 1..7 * TIB + 2,
        ]);
        assert_eq!((runs.count, runs.frames()), (2, 43));
        assert_eq!(runs.index(39), Some(39));
        assert_eq!(runs.index(7 * TIB), Some(40));
    }

    #[test]
    fn too_many_runs_join_where_the_hole_is_narrow() {
        let mut ranges: [Range<usize>; 10] = core::array::from_fn(|at| at * TIB..at * TIB + GIB);
        ranges[4] = 4 * TIB - 6 * GIB..4 * TIB;
        ranges[7] = 7 * TIB - 9 * GIB..7 * TIB;
        // Two holes go: those before the fifth range and before the eighth.
        ranges[3] = 3 * TIB..4 * TIB - 11 * GIB;
        ranges[6] = 6 * TIB..7 * TIB - 15 * GIB;
        let runs = runs(&ranges);
        assert_eq!(runs.count, MOST);
        assert!(runs.index(4 * TIB - 7 * GIB).is_some());
        assert!(runs.index(7 * TIB - 10 * GIB).is_some());
        assert_eq!(runs.index(TIB - 1), None);
    }

    #[test]
    fn nothing() {
        let runs = Runs::of(core::iter::empty());
        assert_eq!((runs.frames(), runs.index(0)), (0, None));
    }
}
