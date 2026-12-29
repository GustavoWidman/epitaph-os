//! What of a file is on its way to a server that has it, and how much of it
//! may be.

use alloc::{collections::BTreeMap, vec::Vec};
use core::{iter, mem, ops::Range};

/// The least pages that a server may owe an answer for, so that a write gets
/// on however little memory there is.
const LEAST: u64 = 32;

/// The pages of the longest request, 1 MiB.
const LONGEST: u64 = 256;

/// The changes of one file that the server has not answered yet, as ranges of
/// bytes. One whose caller was killed is among them: the server may still get
/// to it, so whatever touches the same bytes waits.
#[derive(Default)]
pub struct Spans {
    next: u64,
    on_the_way: BTreeMap<u64, Range<u64>>,
}

impl Spans {
    /// Adds a change of `range`, and returns its number.
    pub fn begin(&mut self, range: Range<u64>) -> u64 {
        let number = self.next;
        self.next += 1;
        self.on_the_way.insert(number, range);
        number
    }

    /// The change with that number is over.
    pub fn end(&mut self, number: u64) {
        self.on_the_way.remove(&number);
    }

    /// The number of the next change, which every one before is less than.
    pub fn next(&self) -> u64 {
        self.next
    }

    /// Whether a change of some byte in `range` with a number less than
    /// `before` is on its way.
    pub fn has_any(&self, range: &Range<u64>, before: u64) -> bool {
        let mut earlier = self.on_the_way.range(..before);
        earlier.any(|(_, span)| span.start < range.end && range.start < span.end)
    }

    /// The blocks of `size` bytes that they change some byte of, as runs in
    /// order, none of which touches the next.
    pub fn blocks(&self, size: u64) -> Vec<Range<u64>> {
        let spans = self.on_the_way.values().filter(|span| !span.is_empty());
        let mut blocks: Vec<_> = spans
            .map(|span| span.start / size..span.end.div_ceil(size))
            .collect();
        blocks.sort_unstable_by_key(|run| run.start);
        blocks.dedup_by(|next, run| {
            let is_joined = next.start <= run.end;
            if is_joined {
                run.end = run.end.max(next.end);
            }
            is_joined
        });
        blocks
    }

    pub fn is_empty(&self) -> bool {
        self.on_the_way.is_empty()
    }
}

/// What of `range` is in `runs`, which are in order and apart.
pub fn parts_in(runs: &[Range<u64>], range: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
    let first = runs.partition_point(|run| run.end <= range.start);
    let runs = runs[first..].iter();
    runs.map(move |run| run.start.max(range.start)..run.end.min(range.end))
        .take_while(|part| !part.is_empty())
}

/// What of `range` none of `busy` has. Those are in it, in order.
pub fn gaps(
    range: Range<u64>,
    busy: impl Iterator<Item = Range<u64>>,
) -> impl Iterator<Item = Range<u64>> {
    let mut at = range.start;
    busy.chain(iter::once(range.end..range.end))
        .map(move |busy| mem::replace(&mut at, busy.end)..busy.start)
        .filter(|gap| !gap.is_empty())
}

/// Cuts `range` into pieces of up to `most`.
pub fn pieces(range: Range<u64>, most: u64) -> impl Iterator<Item = Range<u64>> {
    let most = most.max(1);
    let count = range.end.saturating_sub(range.start).div_ceil(most);
    (0..count).map(move |at| {
        let start = range.start + at * most;
        start..range.end.min(start.saturating_add(most))
    })
}

/// How many pages one server may owe an answer for before who changes more
/// waits, of the `dirty` pages that the machine may have.
///
/// A server on this machine needs memory to answer, so it is a hundredth, as
/// on Linux. For one elsewhere, `others` is how many all other servers owe:
/// together they may owe half, and one that is away leaves a hundredth to
/// each of the others. It is no more than an eighth of what the memory `group`
/// of the caller may have, which a server here may be in too.
pub fn allowance(dirty: u64, others: Option<u64>, group: Option<u64>) -> u64 {
    let left = others.map_or(0, |others| (dirty / 2).saturating_sub(others));
    let share = group.map_or(u64::MAX, |limit| limit / 8);
    left.max(dirty / 100).min(share).max(LEAST)
}

/// How many pages have to change before those of a server that may owe `most`
/// are sent, though nobody waits for them: as many as the longest request
/// takes, so that a program that writes a little at a time costs no request
/// each time, and few enough that the server has work while others change.
pub fn batch(most: u64) -> u64 {
    (most / 4).min(LONGEST)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn a_change_is_in_the_way_until_it_is_over() {
        let mut spans = Spans::default();
        let first = spans.begin(10..20);
        let second = spans.begin(15..30);
        let mark = spans.next();
        let third = spans.begin(40..50);
        assert!(spans.has_any(&(0..11), mark));
        assert!(!spans.has_any(&(0..10), mark));
        assert!(!spans.has_any(&(30..40), u64::MAX));
        assert!(spans.has_any(&(49..u64::MAX), u64::MAX));
        assert!(!spans.has_any(&(49..u64::MAX), mark), "it came later");
        spans.end(first);
        assert!(!spans.has_any(&(10..15), u64::MAX));
        assert!(spans.has_any(&(10..16), u64::MAX));
        spans.end(second);
        spans.end(second);
        assert!(!spans.has_any(&(0..u64::MAX), mark));
        assert!(!spans.is_empty());
        spans.end(third);
        assert!(spans.is_empty());
    }

    #[test]
    fn nothing_overlaps_no_bytes() {
        let mut spans = Spans::default();
        spans.begin(5..5);
        assert!(!spans.has_any(&(0..5), u64::MAX));
        spans.begin(0..10);
        assert!(!spans.has_any(&(10..10), u64::MAX));
    }

    #[test]
    fn blocks_are_those_that_change() {
        let mut spans = Spans::default();
        assert_eq!(spans.blocks(10), vec![]);
        for span in [95..101, 20..30, 3..4, 25..41, 70..70, 60..61] {
            spans.begin(span);
        }
        assert_eq!(spans.blocks(10), vec![0..1, 2..5, 6..7, 9..11]);
        spans.begin(35..u64::MAX);
        assert_eq!(spans.blocks(10), vec![0..1, 2..u64::MAX.div_ceil(10)]);
    }

    #[test]
    fn parts_are_cut_to_the_range() {
        let runs = [0..2, 4..6, 8..12];
        let parts = |range| parts_in(&runs, range).collect::<Vec<_>>();
        assert_eq!(parts(0..20), runs);
        assert_eq!(parts(5..9), vec![5..6, 8..9]);
        assert_eq!(parts(2..4), vec![]);
        assert_eq!(parts(12..20), vec![]);
        assert_eq!(parts(9..10), vec![9..10]);
    }

    #[test]
    fn gaps_are_what_is_left() {
        let left = |busy: &[Range<u64>]| gaps(3..10, busy.iter().cloned()).collect::<Vec<_>>();
        assert_eq!(left(&[]), vec![3..10]);
        assert_eq!(left(&[3..4, 6..7]), vec![4..6, 7..10]);
        assert_eq!(left(&[5..6, 6..10]), vec![3..5]);
        assert_eq!(left(&[3..5, 5..10]), vec![]);
    }

    #[test]
    fn pieces_cover_a_range_once() {
        let cut = |range, most| pieces(range, most).collect::<Vec<_>>();
        assert_eq!(cut(3..10, 3), vec![3..6, 6..9, 9..10]);
        assert_eq!(cut(3..9, 3), vec![3..6, 6..9]);
        assert_eq!(cut(3..3, 3), vec![]);
        assert_eq!(cut(0..2, 0), vec![0..1, 1..2]);
        let end = u64::MAX;
        assert_eq!(cut(end - 3..end, 2), vec![end - 3..end - 1, end - 1..end]);
    }

    #[test]
    fn a_small_group_owes_little() {
        assert_eq!(allowance(1_000_000, None, None), 10_000);
        assert_eq!(allowance(1_000_000, None, Some(16_384)), 2048);
        assert_eq!(allowance(1_000_000, None, Some(100)), LEAST);
        assert_eq!(allowance(0, None, None), LEAST);
        assert_eq!(allowance(1_000_000, Some(0), Some(16_384)), 2048);
    }

    #[test]
    fn servers_elsewhere_share_half() {
        let allowance = |others| allowance(1_000_000, Some(others), None);
        assert_eq!(allowance(0), 500_000);
        assert_eq!(allowance(200_000), 300_000);
        assert_eq!(allowance(495_000), 10_000);
        assert_eq!(allowance(2_000_000), 10_000);
    }

    #[test]
    fn a_batch_is_part_of_what_may_be_owed() {
        assert_eq!(batch(LEAST), 8);
        assert_eq!(batch(1000), 250);
        assert_eq!(batch(1_000_000), LONGEST);
    }
}
