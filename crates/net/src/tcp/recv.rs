//! The receive queue: bytes in order, ready for the program, and the
//! segments that arrived ahead of a gap, kept until it fills.

use alloc::{collections::VecDeque, vec::Vec};

use super::seq::Seq;
use crate::bytes::{Bytes, Payload};

/// The most out-of-order pieces kept; past it, new ones are dropped, so
/// tiny segments cannot pin more bookkeeping than data.
const MAX_AHEAD: usize = 512;

/// A piece this short joins the buffer of one before it as short when the
/// program has not read that yet. A piece pins the whole buffer its packet
/// came in, so a peer sending a byte at a time would otherwise make a
/// full window hold thousands of times its size.
const COALESCE: usize = 512;
/// The room of a buffer that gathers short pieces.
const GATHER: usize = 4096;

#[derive(Default)]
pub struct ReceiveQueue {
    ready: VecDeque<Bytes>,
    ready_len: usize,
    /// Pieces past the next expected byte, by sequence, disjoint.
    ahead: VecDeque<(Seq, Bytes)>,
    ahead_len: usize,
    dropped: bool,
    /// Where the latest out-of-order piece started, for the first SACK
    /// block.
    latest: Option<Seq>,
}

impl ReceiveQueue {
    /// Bytes ready for the program.
    pub fn ready(&self) -> usize {
        self.ready_len
    }

    /// Bytes held in all, ready or ahead of a gap.
    pub fn held(&self) -> usize {
        self.ready_len + self.ahead_len
    }

    /// Whether the last out-of-order insertion hit the fragment limit.
    pub fn dropped(&self) -> bool {
        self.dropped
    }

    pub fn has_gap(&self) -> bool {
        !self.ahead.is_empty()
    }

    /// Takes in segment data at `seq`, which the caller trimmed so that it
    /// starts no earlier than `next`, the next byte expected, and ends
    /// inside the window. Returns how far `next` moves.
    pub fn insert(&mut self, next: Seq, seq: Seq, payload: Payload) -> usize {
        if seq != next {
            self.dropped = false;
            let mut at = seq;
            for piece in payload.into_pieces() {
                let length = piece.len();
                self.insert_ahead(at, piece);
                at = at + length;
            }
            self.latest = Some(seq);
            return 0;
        }
        let mut moved = payload.len();
        for piece in payload.into_pieces() {
            self.push_ready(piece);
        }
        // Pull in what the gap held back.
        while let Some((start, _)) = self.ahead.front() {
            let expected = next + moved;
            if *start > expected {
                break;
            }
            let (start, mut piece) = self.ahead.pop_front().expect("a front");
            self.ahead_len -= piece.len();
            let overlap = expected.since(start);
            if overlap >= piece.len() {
                continue;
            }
            piece.advance(overlap);
            moved += piece.len();
            self.push_ready(piece);
        }
        if self.ahead.is_empty() {
            self.latest = None;
        }
        moved
    }

    /// Takes in the next bytes expected, when nothing is ahead of them.
    pub fn push(&mut self, bytes: Bytes) {
        debug_assert!(!self.has_gap());
        self.push_ready(bytes);
    }

    fn push_ready(&mut self, mut piece: Bytes) {
        self.ready_len += piece.len();
        if piece.len() <= COALESCE {
            if let Some(last) = self.ready.back_mut() {
                let short = last.len() <= COALESCE;
                let taken = last.append(piece.as_slice());
                if taken == piece.len() {
                    return;
                }
                piece.advance(taken);
                if short {
                    let mut gather = Vec::with_capacity(GATHER);
                    gather.extend_from_slice(piece.as_slice());
                    piece = Bytes::from_vec(gather);
                }
            }
        }
        self.ready.push_back(piece);
    }

    /// Keeps the parts of `piece`, at `start`, that no held piece covers.
    fn insert_ahead(&mut self, start: Seq, piece: Bytes) {
        let end = start + piece.len();
        let mut cursor = start;
        let mut index = self
            .ahead
            .partition_point(|(at, held)| *at + held.len() <= start);
        while cursor < end {
            match self.ahead.get(index) {
                Some(&(at, ref held)) if at <= cursor => {
                    cursor = cursor.max(at + held.len());
                    index += 1;
                }
                next => {
                    let gap_end = next.map_or(end, |&(at, _)| at.min(end));
                    if self.ahead.len() >= MAX_AHEAD {
                        self.dropped = true;
                        return;
                    }
                    let part = piece.slice(cursor.since(start)..gap_end.since(start));
                    self.ahead_len += part.len();
                    self.ahead.insert(index, (cursor, part));
                    index += 1;
                    cursor = gap_end;
                }
            }
        }
    }

    /// Takes up to `max` ready bytes from the front, in one slice.
    pub fn take(&mut self, max: usize) -> Option<Bytes> {
        let front = self.ready.front_mut()?;
        if max == 0 {
            return None;
        }
        if front.len() <= max {
            let piece = self.ready.pop_front().expect("a front");
            self.ready_len -= piece.len();
            return Some(piece);
        }
        let piece = front.slice(0..max);
        front.advance(max);
        self.ready_len -= max;
        Some(piece)
    }

    /// Puts back what [`Self::take`] returned last.
    pub fn put_back(&mut self, piece: Bytes) {
        self.ready_len += piece.len();
        self.ready.push_front(piece);
    }

    /// Up to `max` ready bytes from `offset` on, in one slice, leaving
    /// them queued.
    pub fn peek(&self, offset: usize, max: usize) -> Option<Bytes> {
        let mut skip = offset;
        for piece in &self.ready {
            if skip >= piece.len() {
                skip -= piece.len();
                continue;
            }
            let take = (piece.len() - skip).min(max);
            return (take > 0).then(|| piece.slice(skip..skip + take));
        }
        None
    }

    /// Drops every ready byte; returns how many.
    pub fn discard(&mut self) -> usize {
        let dropped = self.ready_len;
        self.ready.clear();
        self.ready_len = 0;
        dropped
    }

    /// Fills `out` with SACK blocks: the run holding the latest
    /// out-of-order piece first, as RFC 2018 asks, then the others.
    pub fn sack_blocks(&self, out: &mut [(Seq, Seq)]) -> usize {
        let mut runs = self.runs();
        let mut count = 0;
        if let Some(latest) = self.latest {
            if let Some(run) = self.runs().find(|&(s, e)| s <= latest && latest < e) {
                if count < out.len() {
                    out[count] = run;
                    count += 1;
                }
            }
        }
        let first = (count > 0).then(|| out[0]);
        for run in &mut runs {
            if count == out.len() {
                break;
            }
            if Some(run) != first {
                out[count] = run;
                count += 1;
            }
        }
        count
    }

    /// The held pieces merged into contiguous runs.
    fn runs(&self) -> impl Iterator<Item = (Seq, Seq)> + '_ {
        let mut pieces = self.ahead.iter().peekable();
        core::iter::from_fn(move || {
            let (start, piece) = pieces.next()?;
            let mut end = *start + piece.len();
            while let Some((next, piece)) = pieces.peek() {
                if *next != end {
                    break;
                }
                end = *next + piece.len();
                pieces.next();
            }
            Some((*start, end))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(data: &[u8]) -> Payload {
        Payload::from_bytes(Bytes::copy_from(data))
    }

    fn drain(queue: &mut ReceiveQueue) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(piece) = queue.take(7) {
            out.extend_from_slice(piece.as_slice());
        }
        out
    }

    #[test]
    fn fills_gaps_with_overlaps() {
        let data: Vec<u8> = (0..100).collect();
        let mut queue = ReceiveQueue::default();
        let base = Seq(u32::MAX - 30);
        assert_eq!(queue.insert(base, base + 50, payload(&data[50..70])), 0);
        assert_eq!(queue.insert(base, base + 60, payload(&data[60..90])), 0);
        assert_eq!(queue.insert(base, base + 20, payload(&data[20..30])), 0);
        let mut blocks = [(Seq(0), Seq(0)); 4];
        assert_eq!(queue.sack_blocks(&mut blocks), 2);
        assert_eq!(blocks[0], (base + 20, base + 30));
        assert_eq!(blocks[1], (base + 50, base + 90));
        assert_eq!(queue.held(), 50);
        assert_eq!(queue.insert(base, base, payload(&data[0..25])), 30);
        assert_eq!(queue.ready(), 30);
        assert_eq!(
            queue.insert(base + 30, base + 30, payload(&data[30..55])),
            60
        );
        assert_eq!(drain(&mut queue), data[..90]);
        assert!(!queue.has_gap());
        assert_eq!(queue.held(), 0);
    }

    #[test]
    fn short_pieces_share_buffers() {
        let data: Vec<u8> = (0..20_000).map(|n| n as u8).collect();
        let mut queue = ReceiveQueue::default();
        for (at, byte) in data.iter().enumerate() {
            // Each byte comes in a receive buffer of its own.
            let mut buffer = Vec::with_capacity(2048);
            buffer.extend_from_slice(&[0; 54]);
            buffer.push(*byte);
            let piece = Bytes::from_vec(buffer).slice(54..55);
            queue.insert(Seq(at as u32), Seq(at as u32), Payload::from_bytes(piece));
        }
        assert_eq!(queue.ready(), data.len());
        assert!(queue.ready.len() <= 2 + 2 * data.len() / GATHER);
        assert_eq!(drain(&mut queue), data);
    }

    #[test]
    fn peek_leaves_bytes() {
        let mut queue = ReceiveQueue::default();
        queue.insert(Seq(0), Seq(0), payload(b"hello"));
        queue.insert(Seq(5), Seq(5), payload(b" world"));
        assert_eq!(queue.peek(3, 10).unwrap().as_slice(), b"lo");
        assert_eq!(queue.peek(5, 3).unwrap().as_slice(), b" wo");
        assert!(queue.peek(11, 3).is_none());
        assert_eq!(drain(&mut queue), b"hello world");
    }
}
