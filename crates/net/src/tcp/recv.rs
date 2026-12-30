//! The receive queue: bytes in order, ready for the program, and the
//! segments that arrived ahead of a gap, kept until it fills.

use alloc::{collections::VecDeque, vec::Vec};
use core::num::NonZeroU32;

use super::{
    parts::{are_in_order, check, Wrong},
    room::Room,
    seq::Seq,
};
use crate::bytes::{Bytes, Payload};
use buffer::Buffer;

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
/// About what a piece takes besides its buffer.
const PIECE: usize = 64;
/// Once the pieces keep more than they may, one is copied if its buffer is more
/// than this many times as long.
const WASTE: usize = 2;

#[derive(Default)]
pub struct ReceiveQueue {
    ready: VecDeque<Bytes>,
    ready_len: usize,
    /// Pieces past the next expected byte, by sequence, disjoint.
    ahead: VecDeque<(Seq, Bytes)>,
    ahead_len: usize,
    /// The memory that the pieces keep, more than their bytes: each has the
    /// whole buffer that its packet came in.
    kept: usize,
    /// How much they may keep before short ones are copied, if there is a limit.
    limit: Option<NonZeroU32>,
    dropped: bool,
    /// Where the latest out-of-order piece started, for the first SACK
    /// block.
    latest: Option<Seq>,
}

/// The memory that all of `pieces` keep, which follow each other.
pub fn kept_by<'a>(pieces: impl Iterator<Item = &'a Bytes>) -> usize {
    let mut before = None;
    pieces
        .map(|piece| kept(before.replace(piece), piece, None))
        .sum()
}

/// What `piece` adds to the memory that is kept, between two others. Those in
/// the same buffer keep it once, as far as they are next to each other, so
/// `piece` may come between two that then keep it once each.
pub fn kept(before: Option<&Bytes>, piece: &Bytes, after: Option<&Bytes>) -> usize {
    let shares = |other: Option<&Bytes>| other.is_some_and(|other| other.shares_with(piece));
    if shares(before) || shares(after) {
        return PIECE;
    }
    let parted = before.zip(after).filter(|(a, b)| a.shares_with(b));
    PIECE + piece.capacity() + parted.map_or(0, |(_, after)| after.capacity())
}

/// What a [`ReceiveQueue`] has.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReceiveParts {
    /// What is in order, for the program to read.
    pub ready: Vec<Bytes>,
    /// Where each piece past a gap starts.
    pub ahead: Vec<(Seq, Bytes)>,
    pub dropped: bool,
    pub latest: Option<Seq>,
}

impl ReceiveQueue {
    pub fn fits(&self, room: &mut Room) -> bool {
        let fits = [
            room.ready.fits(self.ready.len()),
            room.ahead.fits(self.ahead.len()),
        ];
        fits == [true; 2]
    }

    /// What it has, whose lists [fit](ReceiveQueue::fits).
    pub fn parts(&self, room: &mut Room) -> ReceiveParts {
        let ReceiveQueue {
            ready,
            ready_len: _,
            ahead,
            ahead_len: _,
            kept: _,
            // It comes from the settings of the connection again.
            limit: _,
            dropped,
            latest,
        } = self;
        ReceiveParts {
            ready: room.ready.take(ready.iter().cloned()),
            ahead: room.ahead.take(ahead.iter().cloned()),
            dropped: *dropped,
            latest: *latest,
        }
    }

    /// The queue of a connection whose next byte is `next`.
    pub fn from_parts(parts: ReceiveParts, next: Seq) -> Result<ReceiveQueue, Wrong> {
        /// The last sequence number that is after another and not before it.
        const FARTHEST: usize = i32::MAX as usize;
        let ReceiveParts {
            ready,
            ahead,
            dropped,
            latest,
        } = parts;
        let ready_len = ready.iter().map(Bytes::len).sum();
        let is_right = ready_len <= FARTHEST && !ready.iter().any(Bytes::is_empty);
        check(is_right, "queue of bytes to read")?;
        let pieces = || ahead.iter().map(|(at, piece)| (*at, piece.len()));
        let is_right = are_in_order(pieces(), (next, next + FARTHEST), 0);
        check(is_right, "queue of bytes past a gap")?;
        let ahead_len = pieces().map(|(_, length)| length).sum();
        let mut queue = ReceiveQueue {
            ready: ready.into(),
            ready_len,
            ahead: ahead.into(),
            ahead_len,
            kept: 0,
            limit: None,
            dropped,
            latest,
        };
        queue.kept =
            kept_by(queue.ready.iter()) + kept_by(queue.ahead.iter().map(|(_, piece)| piece));
        Ok(queue)
    }

    /// Lets the pieces keep `limit` bytes of memory, about: past it, a piece
    /// that would keep much more than its bytes is copied out of its buffer.
    pub fn limit(&mut self, limit: usize) {
        self.limit = NonZeroU32::new(limit.clamp(1, u32::MAX as usize) as u32);
    }

    /// The memory that the pieces keep.
    pub fn kept(&self) -> usize {
        self.kept
    }

    /// Whether there is no room to keep `more`.
    fn is_past(&self, more: usize) -> bool {
        self.limit
            .is_some_and(|limit| self.kept() + more > limit.get() as usize)
    }

    /// Whether `piece` would keep memory that there is no room for.
    fn is_wasteful(&self, piece: &Bytes) -> bool {
        let capacity = piece.capacity();
        capacity > WASTE * piece.len() && self.is_past(capacity)
    }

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

    /// The end of all that waits past a gap.
    pub fn ahead_end(&self) -> Option<Seq> {
        let (start, piece) = self.ahead.back()?;
        Some(*start + piece.len())
    }

    /// The first part of `start..end` that waits past a gap already.
    pub fn held_part(&self, start: Seq, end: Seq) -> Option<(Seq, Seq)> {
        let first = self
            .ahead
            .partition_point(|(at, held)| *at + held.len() <= start);
        let mut part = None;
        for (at, held) in self.ahead.range(first..) {
            let (from, to) = part.unwrap_or(((*at).max(start), (*at).max(start)));
            if *at > to || to >= end {
                break;
            }
            part = Some((from, (*at + held.len()).min(end)));
        }
        part.filter(|(from, to)| from < to)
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
            let next_piece = self.ahead.front().map(|(_, piece)| piece);
            self.kept -= kept(None, &piece, next_piece);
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
        let mut gathers = false;
        if piece.len() <= COALESCE {
            if let Some(last) = self.ready.back_mut() {
                let short = last.len() <= COALESCE;
                let taken = last.append(piece.as_slice());
                if taken == piece.len() {
                    return;
                }
                piece.advance(taken);
                if short {
                    gathers = true;
                    let room = if self.is_past(GATHER) {
                        COALESCE
                    } else {
                        GATHER
                    };
                    let mut gather = Vec::with_capacity(room);
                    gather.extend_from_slice(piece.as_slice());
                    piece = Bytes::from_vec(gather);
                }
            }
        }
        if !gathers && self.is_wasteful(&piece) {
            if let Some(copy) = copied(&piece) {
                piece = copy;
            }
        }
        self.kept += kept(self.ready.back(), &piece, None);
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
                    let mut part = piece.slice(cursor.since(start)..gap_end.since(start));
                    if self.is_wasteful(&part) {
                        // The peer sends again what there is no memory for.
                        let Some(copy) = copied(&part) else {
                            self.dropped = true;
                            return;
                        };
                        part = copy;
                    }
                    self.ahead_len += part.len();
                    let held = |index: usize| self.ahead.get(index).map(|(_, piece)| piece);
                    let before = index.checked_sub(1).and_then(held);
                    self.kept += kept(before, &part, held(index));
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
            self.kept -= kept(None, &piece, self.ready.front());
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
        self.kept += kept(None, &piece, self.ready.front());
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
        while let Some(piece) = self.ready.pop_front() {
            self.kept -= kept(None, &piece, self.ready.front());
        }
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

    /// Whether there are more runs than one acknowledgment is sure to tell.
    pub fn is_scattered(&self) -> bool {
        self.runs().nth(2).is_some()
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

/// `piece` in a buffer of its own, `None` if there is no memory for it.
fn copied(piece: &Bytes) -> Option<Bytes> {
    let mut copy = Buffer::try_new(piece.len())?;
    copy.extend(piece);
    Some(copy.freeze())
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

    /// `data` as it comes in a packet, in a buffer of `capacity`.
    fn received(data: &[u8], capacity: usize) -> Payload {
        let mut buffer = Vec::with_capacity(capacity);
        buffer.extend_from_slice(&[0; 54]);
        buffer.extend_from_slice(data);
        let end = buffer.len();
        Payload::from_bytes(Bytes::from_vec(buffer).slice(54..end))
    }

    /// The memory of the buffers that `queue` has pieces of.
    fn memory(queue: &ReceiveQueue) -> usize {
        let ahead = queue.ahead.iter().map(|(_, piece)| piece);
        let mut buffers: Vec<&Bytes> = Vec::new();
        for piece in queue.ready.iter().chain(ahead) {
            if !buffers.iter().any(|other| other.shares_with(piece)) {
                buffers.push(piece);
            }
        }
        buffers.iter().map(|piece| piece.capacity()).sum()
    }

    const LIMIT: usize = 256 << 10;

    #[test]
    fn short_pieces_ahead_keep_little() {
        for capacity in [2048, 65536] {
            let mut queue = ReceiveQueue::default();
            queue.limit(LIMIT);
            for at in 0..1000 {
                queue.insert(Seq(0), Seq(1 + 2 * at), received(b"x", capacity));
            }
            assert_eq!(queue.held(), MAX_AHEAD);
            assert!(memory(&queue) <= LIMIT + MAX_AHEAD, "{}", memory(&queue));
        }
    }

    #[test]
    fn short_pieces_in_order_keep_little() {
        let mut queue = ReceiveQueue::default();
        queue.limit(LIMIT);
        let data = [7; COALESCE + 1];
        for at in 0..LIMIT / data.len() {
            let at = Seq((at * data.len()) as u32);
            queue.insert(at, at, received(&data, 65536));
        }
        let most = LIMIT + queue.held();
        assert!(memory(&queue) <= most, "{}", memory(&queue));
    }

    #[test]
    fn gathered_pieces_keep_little() {
        let mut queue = ReceiveQueue::default();
        queue.limit(LIMIT);
        let mut at = Seq(0);
        while queue.held() < LIMIT {
            for length in [1, 1, COALESCE + 1] {
                at = at + queue.insert(at, at, received(&[7; COALESCE + 1][..length], 65536));
            }
        }
        let most = LIMIT + 2 * queue.held();
        assert!(memory(&queue) <= most, "{}", memory(&queue));
    }

    #[test]
    fn full_segments_stay_where_they_are() {
        let mut queue = ReceiveQueue::default();
        queue.limit(LIMIT);
        let data = [7; 1448];
        for at in 0..LIMIT / data.len() {
            let packet = received(&data, 2048);
            let whole = packet.pieces()[0].clone();
            let at = Seq((at * data.len()) as u32);
            queue.insert(at, at, packet);
            assert!(queue.ready.back().unwrap().shares_with(&whole));
        }
    }

    /// The memory that `queue` counts, from the start.
    fn counted(queue: &ReceiveQueue) -> usize {
        fn all<'a>(pieces: impl Iterator<Item = &'a Bytes>) -> usize {
            let mut last = None;
            pieces
                .map(|piece| kept(last.replace(piece), piece, None))
                .sum()
        }
        all(queue.ready.iter()) + all(queue.ahead.iter().map(|(_, piece)| piece))
    }

    #[test]
    fn a_copy_comes_between_two_pieces_of_one_buffer() {
        let data: Vec<u8> = (0..4000).map(|n| (n % 251) as u8).collect();
        let sent = Bytes::copy_from(&data);
        let mut queue = ReceiveQueue::default();
        for part in [1000..2000, 3000..4000] {
            let piece = Payload::from_bytes(sent.slice(part.clone()));
            queue.insert(Seq(0), Seq(part.start as u32), piece);
        }
        queue.insert(Seq(0), Seq(2000), received(&data[2000..3000], 2048));
        assert_eq!(queue.kept(), counted(&queue));
        let first = Payload::from_bytes(sent.slice(0..1000));
        assert_eq!(queue.insert(Seq(0), Seq(0), first), data.len());
        assert_eq!(queue.kept(), counted(&queue));
        assert_eq!(drain(&mut queue), data);
        assert_eq!(queue.kept(), 0);
    }

    #[test]
    fn counts_what_it_keeps() {
        let mut state = 1u32;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 8) as usize % below
        };
        let data: Vec<u8> = (0..60_000).map(|n| (n % 251) as u8).collect();
        // Between sockets of one machine a segment is a part of what the sender
        // wrote, and one that is sent again may be a copy.
        let sent = Bytes::copy_from(&data);
        for round in 0..60 {
            let mut queue = ReceiveQueue::default();
            queue.limit([0, 20_000, usize::MAX / 2][round % 3]);
            let (mut next, mut read) = (0, 0);
            while read < data.len() {
                let ahead = [0, 0, random(9000)][random(3)];
                let start = (next + ahead).min(data.len());
                let end = (start + 1 + random(3000)).min(data.len());
                let packet = match random(2) {
                    0 => Payload::from_bytes(sent.slice(start..end)),
                    _ => received(&data[start..end], end - start + 54 + random(9000)),
                };
                // Two pieces of one buffer.
                let half = (end - start) / 2;
                let mut parts = Payload::new();
                if let Some(whole) = packet.pieces().first() {
                    parts.push(whole.slice(0..half));
                    parts.push(whole.slice(half..whole.len()));
                }
                next += queue.insert(Seq(next as u32), Seq(start as u32), parts);
                assert_eq!(queue.kept(), counted(&queue));
                if let Some(piece) = queue.take(1 + random(4000)) {
                    if random(4) == 0 {
                        queue.put_back(piece);
                    } else {
                        assert_eq!(*piece, data[read..read + piece.len()]);
                        read += piece.len();
                    }
                }
                assert_eq!(queue.kept(), counted(&queue));
            }
            assert_eq!(queue.kept(), 0);
        }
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
