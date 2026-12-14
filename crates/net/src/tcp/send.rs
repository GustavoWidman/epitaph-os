//! The send queue: the bytes from the oldest unacknowledged one on, in the
//! buffers the program's writes filled, and the ranges the peer has
//! selectively acknowledged.

use alloc::{collections::VecDeque, vec::Vec};

use super::seq::Seq;
use crate::bytes::{Bytes, Payload};

/// The room a buffer for a small write gets, so later small writes fill
/// it instead of each taking a buffer of its own.
const SMALL_BUFFER: usize = 4096;
/// The most SACKed ranges the scoreboard keeps.
const MAX_SACKED: usize = 32;

#[derive(Default)]
pub struct SendQueue {
    buffers: VecDeque<Bytes>,
    len: usize,
}

impl SendQueue {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Copies `data` to the end of the queue, into the last buffer while it
    /// has room and nothing shares it.
    pub fn write(&mut self, data: &[u8]) {
        let mut rest = data;
        if let Some(last) = self.buffers.back_mut() {
            let taken = last.append(rest);
            rest = &rest[taken..];
        }
        if !rest.is_empty() {
            let mut buffer = Vec::with_capacity(rest.len().max(SMALL_BUFFER));
            buffer.extend_from_slice(rest);
            self.buffers.push_back(Bytes::from_vec(buffer));
        }
        self.len += data.len();
    }

    /// Queues a whole buffer as it is.
    pub fn push(&mut self, bytes: Bytes) {
        if bytes.is_empty() {
            return;
        }
        self.len += bytes.len();
        self.buffers.push_back(bytes);
    }

    /// Drops the first `count` bytes, which the peer acknowledged.
    pub fn consume(&mut self, mut count: usize) {
        count = count.min(self.len);
        self.len -= count;
        while count > 0 {
            let front = self
                .buffers
                .front_mut()
                .expect("the queue holds count bytes");
            if front.len() <= count {
                count -= front.len();
                self.buffers.pop_front();
            } else {
                front.advance(count);
                count = 0;
            }
        }
    }

    /// Up to `length` bytes from `offset` on, in as many slices as a
    /// payload holds; shorter when they span more.
    pub fn payload(&self, offset: usize, length: usize) -> Payload {
        let mut payload = Payload::new();
        let mut skip = offset;
        let mut left = length.min(self.len.saturating_sub(offset));
        for buffer in &self.buffers {
            if left == 0 || payload.is_full() {
                break;
            }
            if skip >= buffer.len() {
                skip -= buffer.len();
                continue;
            }
            let take = (buffer.len() - skip).min(left);
            payload.push(buffer.slice(skip..skip + take));
            left -= take;
            skip = 0;
        }
        payload
    }
}

/// The ranges above the cumulative acknowledgment that the peer reported
/// in SACK blocks, sorted and disjoint.
#[derive(Default)]
pub struct Scoreboard {
    ranges: Vec<(Seq, Seq)>,
}

impl Scoreboard {
    pub fn clear(&mut self) {
        self.ranges.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Adds a block, which the caller checked lies between the cumulative
    /// acknowledgment and the highest byte sent.
    pub fn add(&mut self, left: Seq, right: Seq) {
        if right <= left {
            return;
        }
        let (mut left, mut right) = (left, right);
        self.ranges.retain(|&(start, end)| {
            if end < left || start > right {
                return true;
            }
            left = left.min(start);
            right = right.max(end);
            false
        });
        let at = self.ranges.partition_point(|&(start, _)| start < left);
        self.ranges.insert(at, (left, right));
        if self.ranges.len() > MAX_SACKED {
            // Forget the highest ranges: they only spare retransmissions.
            self.ranges.truncate(MAX_SACKED);
        }
    }

    /// Forgets what the cumulative acknowledgment `una` now covers.
    pub fn advance(&mut self, una: Seq) {
        self.ranges.retain_mut(|range| {
            if range.1 <= una {
                return false;
            }
            range.0 = range.0.max(una);
            true
        });
    }

    /// The SACKed range that holds `seq`, if any.
    pub fn covering(&self, seq: Seq) -> Option<(Seq, Seq)> {
        self.ranges
            .iter()
            .copied()
            .find(|&(start, end)| start <= seq && seq < end)
    }

    /// Bytes SACKed in all.
    pub fn bytes(&self) -> usize {
        self.ranges
            .iter()
            .map(|&(start, end)| end.since(start))
            .sum()
    }

    /// The end of the highest SACKed range.
    pub fn highest(&self) -> Option<Seq> {
        self.ranges.last().map(|&(_, end)| end)
    }

    /// The first byte at or after `from` that is not SACKed and lies below
    /// the highest SACKed byte: the start of the next hole, and its end.
    pub fn next_hole(&self, from: Seq) -> Option<(Seq, Seq)> {
        let mut at = from;
        for &(start, end) in &self.ranges {
            if end <= at {
                continue;
            }
            if start > at {
                return Some((at, start));
            }
            at = end;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_writes_share_a_buffer() {
        let mut queue = SendQueue::default();
        for _ in 0..100 {
            queue.write(b"0123456789");
        }
        assert_eq!(queue.len(), 1000);
        assert_eq!(queue.buffers.len(), 1);
        let sent = queue.payload(0, 10);
        queue.write(b"abc");
        // A buffer a segment refers to is not written again.
        assert_eq!(queue.buffers.len(), 2);
        assert_eq!(sent.to_vec(), b"0123456789");
        assert_eq!(queue.payload(995, 100).to_vec(), b"56789abc");
        queue.consume(998);
        assert_eq!(queue.payload(0, 100).to_vec(), b"89abc");
    }

    #[test]
    fn holes_between_sacked_ranges() {
        let mut board = Scoreboard::default();
        board.add(Seq(200), Seq(300));
        board.add(Seq(500), Seq(600));
        board.add(Seq(250), Seq(350));
        assert_eq!(board.ranges, [(Seq(200), Seq(350)), (Seq(500), Seq(600))]);
        assert_eq!(board.next_hole(Seq(100)), Some((Seq(100), Seq(200))));
        assert_eq!(board.next_hole(Seq(200)), Some((Seq(350), Seq(500))));
        assert_eq!(board.next_hole(Seq(550)), None);
        assert_eq!(board.bytes(), 250);
        board.advance(Seq(520));
        assert_eq!(board.ranges, [(Seq(520), Seq(600))]);
        assert_eq!(board.covering(Seq(599)), Some((Seq(520), Seq(600))));
    }
}
