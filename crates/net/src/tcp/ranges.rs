//! Stretches of the sequence space, sorted, disjoint and not adjacent.

use alloc::vec::Vec;

use super::seq::Seq;

pub struct Ranges {
    ranges: Vec<(Seq, Seq)>,
    bytes: usize,
}

impl Ranges {
    pub const fn new() -> Ranges {
        Ranges {
            ranges: Vec::new(),
            bytes: 0,
        }
    }

    pub fn clear(&mut self) {
        self.ranges.clear();
        self.bytes = 0;
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn first(&self) -> Option<(Seq, Seq)> {
        self.ranges.first().copied()
    }

    /// Where the last one ends.
    pub fn end(&self) -> Option<Seq> {
        self.ranges.last().map(|&(_, end)| end)
    }

    /// Those that overlap `start..end` or lie next to it.
    fn near(&self, start: Seq, end: Seq) -> core::ops::Range<usize> {
        let first = self.ranges.partition_point(|range| range.1 < start);
        let count = self.ranges[first..].partition_point(|range| range.0 <= end);
        first..first + count
    }

    /// Whether adding `start..end` makes none more.
    pub fn joins(&self, start: Seq, end: Seq) -> bool {
        !self.near(start, end).is_empty()
    }

    pub fn add(&mut self, mut start: Seq, mut end: Seq) {
        if end <= start {
            return;
        }
        let near = self.near(start, end);
        for &(from, to) in &self.ranges[near.clone()] {
            start = start.min(from);
            end = end.max(to);
            self.bytes -= to.since(from);
        }
        self.bytes += end.since(start);
        self.ranges.splice(near, [(start, end)]);
    }

    pub fn remove(&mut self, start: Seq, end: Seq) {
        if self.is_empty() {
            return;
        }
        let near = self.near(start, end);
        if end <= start || near.is_empty() {
            return;
        }
        let (first, last) = (self.ranges[near.start], self.ranges[near.end - 1]);
        for &(from, to) in &self.ranges[near.clone()] {
            self.bytes -= to.since(from);
        }
        let left = [(first.0, first.1.min(start)), (last.0.max(end), last.1)];
        let left = left.into_iter().filter(|&(from, to)| from < to);
        self.bytes += left.clone().map(|(from, to)| to.since(from)).sum::<usize>();
        self.ranges.splice(near, left);
    }

    /// How many bytes of `start..end` are in one.
    pub fn within(&self, (start, end): (Seq, Seq)) -> usize {
        let next = self.ranges.partition_point(|range| range.1 <= start);
        let ranges = self.ranges.iter().skip(next);
        ranges
            .take_while(|range| range.0 < end)
            .map(|range| range.1.min(end).since(range.0.max(start)))
            .sum()
    }

    /// The first stretch of `start..end` that is in none.
    pub fn gap(&self, start: Seq, end: Seq) -> Option<(Seq, Seq)> {
        let next = self.ranges.partition_point(|range| range.1 <= start);
        let (start, next) = match self.ranges.get(next) {
            Some(range) if range.0 <= start => (range.1, next + 1),
            _ => (start, next),
        };
        let end = self.ranges.get(next).map_or(end, |range| range.0.min(end));
        (start < end).then_some((start, end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Every operation against a map of single bytes, across the wrap.
    #[test]
    fn ranges_are_the_bytes_put_in_and_taken_out() {
        const SPACE: usize = 40;
        let base = Seq(u32::MAX - 20);
        let mut ranges = Ranges::new();
        let mut bytes = [false; SPACE];
        let mut random = 1u64;
        let mut next = |below: usize| {
            random = random.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (random >> 33) as usize % below
        };
        for _ in 0..20_000 {
            let (start, length) = (next(SPACE), next(9));
            let end = (start + length).min(SPACE);
            let adds = next(2) == 0;
            let count = ranges.len();
            let joins = ranges.joins(base + start, base + end);
            match adds {
                true => ranges.add(base + start, base + end),
                false => ranges.remove(base + start, base + end),
            }
            bytes[start..end].fill(adds);
            if adds && start < end {
                assert_eq!(joins, ranges.len() <= count);
            }
            let mut expected = vec![];
            let mut at = 0;
            for run in bytes.chunk_by(|a, b| a == b) {
                if run[0] {
                    expected.push((base + at, base + at + run.len()));
                }
                at += run.len();
            }
            assert_eq!(ranges.ranges, expected);
            assert_eq!(ranges.bytes(), bytes.iter().filter(|&&set| set).count());
            assert_eq!(ranges.first(), expected.first().copied());
            assert_eq!(ranges.end(), expected.last().map(|range| range.1));
            let (from, to) = (next(SPACE), next(SPACE + 1));
            let gap = (from..to).find(|&at| !bytes[at]).map(|start| {
                let rest = &bytes[start..to];
                let length = rest.iter().position(|&set| set).unwrap_or(rest.len());
                (base + start, base + start + length)
            });
            assert_eq!(ranges.gap(base + from, base + to), gap);
            let (from, to) = (from.min(to), from.max(to));
            let within = bytes[from..to].iter().filter(|&&set| set).count();
            assert_eq!(ranges.within((base + from, base + to)), within);
        }
    }
}
