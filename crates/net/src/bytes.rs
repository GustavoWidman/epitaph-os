//! Packet memory: shared byte slices, payloads made of a few of them, and
//! packets that carry their headers inline.

use alloc::{sync::Arc, vec::Vec};
use core::ops::Range;

/// A shared, immutable slice of a buffer. Cloning one takes a reference,
/// not a copy. The buffer's owner may still append to it while nothing
/// else refers to it, which is how a send queue grows its last buffer.
#[derive(Clone, Default)]
pub struct Bytes {
    buffer: Option<Arc<Vec<u8>>>,
    start: usize,
    end: usize,
}

impl Bytes {
    pub fn from_vec(data: Vec<u8>) -> Bytes {
        let end = data.len();
        if end == 0 {
            return Bytes::default();
        }
        Bytes {
            buffer: Some(Arc::new(data)),
            start: 0,
            end,
        }
    }

    pub fn copy_from(data: &[u8]) -> Bytes {
        Bytes::from_vec(data.to_vec())
    }

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    pub fn as_slice(&self) -> &[u8] {
        match &self.buffer {
            Some(buffer) => &buffer[self.start..self.end],
            None => &[],
        }
    }

    /// The bytes at `range` of this slice, sharing the buffer.
    pub fn slice(&self, range: Range<usize>) -> Bytes {
        assert!(range.start <= range.end && range.end <= self.len());
        if range.start == range.end {
            return Bytes::default();
        }
        Bytes {
            buffer: self.buffer.clone(),
            start: self.start + range.start,
            end: self.start + range.end,
        }
    }

    /// Drops the first `count` bytes.
    pub fn advance(&mut self, count: usize) {
        assert!(count <= self.len());
        self.start += count;
        if self.start == self.end {
            *self = Bytes::default();
        }
    }

    /// Keeps the first `count` bytes.
    pub fn truncate(&mut self, count: usize) {
        if count < self.len() {
            self.end = self.start + count;
        }
    }

    /// The bytes to write to, when nothing else refers to their buffer.
    fn unshared(&mut self) -> Option<&mut [u8]> {
        let vec = Arc::get_mut(self.buffer.as_mut()?)?;
        Some(&mut vec[self.start..self.end])
    }

    /// Appends `data` in place when this slice ends at its buffer's end,
    /// nothing else refers to the buffer, and it has room without growing.
    /// Returns how many bytes it took.
    pub fn append(&mut self, data: &[u8]) -> usize {
        let Some(buffer) = self.buffer.as_mut() else {
            return 0;
        };
        let end = self.end;
        let Some(vec) = Arc::get_mut(buffer) else {
            return 0;
        };
        if vec.len() != end {
            return 0;
        }
        let take = data.len().min(vec.capacity() - vec.len());
        vec.extend_from_slice(&data[..take]);
        self.end += take;
        take
    }
}

impl core::fmt::Debug for Bytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Bytes({})", self.len())
    }
}

impl PartialEq for Bytes {
    fn eq(&self, other: &Bytes) -> bool {
        self.as_slice() == other.as_slice()
    }
}

/// The most slices one payload holds.
pub const PIECES: usize = 4;

/// A packet's data: up to [`PIECES`] slices, read in order.
#[derive(Clone, Default, Debug)]
pub struct Payload {
    pieces: [Bytes; PIECES],
    count: usize,
    len: usize,
}

impl Payload {
    pub fn new() -> Payload {
        Payload::default()
    }

    pub fn from_bytes(bytes: Bytes) -> Payload {
        let mut payload = Payload::new();
        payload.push(bytes);
        payload
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_full(&self) -> bool {
        self.count == PIECES
    }

    /// Adds `bytes` at the end; false when the payload has no slot left.
    pub fn push(&mut self, bytes: Bytes) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if self.count == PIECES {
            return false;
        }
        self.len += bytes.len();
        self.pieces[self.count] = bytes;
        self.count += 1;
        true
    }

    pub fn pieces(&self) -> &[Bytes] {
        &self.pieces[..self.count]
    }

    pub fn into_pieces(self) -> impl Iterator<Item = Bytes> {
        let count = self.count;
        self.pieces.into_iter().take(count)
    }

    /// The payload's bytes from `offset` on, sharing its slices.
    pub fn split_off_front(&self, offset: usize) -> Payload {
        let mut rest = Payload::new();
        let mut skip = offset;
        for piece in self.pieces() {
            if skip >= piece.len() {
                skip -= piece.len();
                continue;
            }
            rest.push(piece.slice(skip..piece.len()));
            skip = 0;
        }
        rest
    }

    /// Drops the first `count` bytes.
    pub fn advance(&mut self, count: usize) {
        let mut left = count.min(self.len);
        self.len -= left;
        let mut kept = 0;
        for index in 0..self.count {
            let mut piece = core::mem::take(&mut self.pieces[index]);
            let skip = left.min(piece.len());
            left -= skip;
            piece.advance(skip);
            if !piece.is_empty() {
                self.pieces[kept] = piece;
                kept += 1;
            }
        }
        self.count = kept;
    }

    /// Keeps the first `count` bytes.
    pub fn truncate(&mut self, count: usize) {
        let mut left = count;
        for index in 0..self.count {
            let piece = &mut self.pieces[index];
            if left >= piece.len() {
                left -= piece.len();
                continue;
            }
            piece.truncate(left);
            let keep = if piece.is_empty() { index } else { index + 1 };
            for dropped in &mut self.pieces[keep..self.count] {
                *dropped = Bytes::default();
            }
            self.count = keep;
            break;
        }
        self.len = self.len.min(count);
    }

    /// Copies the payload into `out`, which must hold at least its length.
    pub fn copy_to(&self, out: &mut [u8]) {
        let mut at = 0;
        for piece in self.pieces() {
            out[at..at + piece.len()].copy_from_slice(piece.as_slice());
            at += piece.len();
        }
    }

    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = alloc::vec![0; self.len];
        self.copy_to(&mut out);
        out
    }

    /// The payload as one slice, copying only when it spans several.
    pub fn contiguous(&self) -> Bytes {
        match self.count {
            0 => Bytes::default(),
            1 => self.pieces[0].clone(),
            _ => Bytes::from_vec(self.to_vec()),
        }
    }
}

/// The most header bytes a packet carries inline: an IPv4 header and a
/// TCP header, each with every option.
pub const HEAD: usize = 120;

/// What is known of the checksum of a packet's TCP or UDP header. The
/// checksum of an IPv4 header is always in its field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checksum {
    /// In the field, and nobody has checked it.
    Unchecked,
    /// In the field, and checked.
    Valid,
    /// Not in the field. Whatever puts the packet on a wire computes it or
    /// has the device do it; a receiver on this machine takes the packet as
    /// it is.
    Missing,
}

/// A packet: its network and transport headers inline, its payload in
/// shared slices. A packet from the wire keeps everything in its payload
/// and no head, until something writes to its headers.
#[derive(Clone)]
pub struct Packet {
    head: [u8; HEAD],
    head_len: usize,
    pub payload: Payload,
    pub checksum: Checksum,
    /// A super-segment's MSS, or the length of each of the datagrams that a
    /// UDP packet carries: the output path splits the packet into segments
    /// of this many payload bytes, by device segmentation offload or
    /// `gso::segment`.
    pub gso: Option<u16>,
}

impl Packet {
    /// A packet with `head` as its headers.
    pub fn new(head: &[u8], payload: Payload, checksum: Checksum) -> Packet {
        let mut packet = Packet {
            head: [0; HEAD],
            head_len: head.len(),
            payload,
            checksum,
            gso: None,
        };
        packet.head[..head.len()].copy_from_slice(head);
        packet
    }

    /// A packet as it came off a link: every byte in its payload.
    pub fn from_wire(bytes: Bytes) -> Packet {
        Packet {
            head: [0; HEAD],
            head_len: 0,
            payload: Payload::from_bytes(bytes),
            checksum: Checksum::Unchecked,
            gso: None,
        }
    }

    pub fn head(&self) -> &[u8] {
        &self.head[..self.head_len]
    }

    /// The packet's front to write to, with at least its first `len` bytes
    /// in it, which the packet must have. Headers that arrived in a shared
    /// buffer move into the head; the payload stays where it is, except
    /// behind headers longer than a head, when the whole packet is copied.
    pub fn front_mut(&mut self, len: usize) -> &mut [u8] {
        debug_assert!(len <= self.len());
        if len <= self.head_len {
            return &mut self.head[..self.head_len];
        }
        if len <= HEAD {
            let missing = len - self.head_len;
            let mut at = self.head_len;
            for piece in self.payload.pieces() {
                let take = piece.len().min(len - at);
                self.head[at..at + take].copy_from_slice(&piece.as_slice()[..take]);
                at += take;
            }
            self.payload.advance(missing);
            self.head_len = len;
            return &mut self.head[..len];
        }
        let whole = self.head_len == 0 && self.payload.pieces().len() == 1;
        if !whole || self.payload.pieces[0].unshared().is_none() {
            self.payload = Payload::from_bytes(Bytes::from_vec(self.to_wire()));
            self.head_len = 0;
        }
        self.payload.pieces[0]
            .unshared()
            .expect("a buffer of one owner")
    }

    /// Puts `bytes`, a few, in front.
    pub fn prepend(&mut self, bytes: &[u8]) {
        let len = self.head_len + bytes.len();
        if len > HEAD {
            let whole = [bytes, &self.to_wire()].concat();
            self.payload = Payload::from_bytes(Bytes::from_vec(whole));
            self.head_len = 0;
            return;
        }
        self.head.copy_within(..self.head_len, bytes.len());
        self.head[..bytes.len()].copy_from_slice(bytes);
        self.head_len = len;
    }

    /// Drops the first `count` bytes.
    pub fn advance(&mut self, count: usize) {
        let of_head = count.min(self.head_len);
        self.head.copy_within(of_head..self.head_len, 0);
        self.head_len -= of_head;
        self.payload.advance(count - of_head);
    }

    pub fn len(&self) -> usize {
        self.head_len + self.payload.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bytes headers are parsed from: the head, or the first slice of
    /// a packet from the wire.
    pub fn front(&self) -> &[u8] {
        if self.head_len > 0 {
            self.head()
        } else {
            self.payload.pieces().first().map_or(&[], Bytes::as_slice)
        }
    }

    /// The packet's bytes from `offset` on. Those in the head, which hold
    /// none of a payload the stack built or passed on, are copied.
    pub fn tail(&self, offset: usize) -> Payload {
        if let Some(into_payload) = offset.checked_sub(self.head_len) {
            return self.payload.split_off_front(into_payload);
        }
        let mut tail = Payload::from_bytes(Bytes::copy_from(&self.head()[offset..]));
        if self.payload.pieces().iter().all(|p| tail.push(p.clone())) {
            return tail;
        }
        Payload::from_bytes(Bytes::from_vec(self.to_wire().split_off(offset)))
    }

    /// The whole packet as one buffer, as a link sends it.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len());
        out.extend_from_slice(self.head());
        for piece in self.payload.pieces() {
            out.extend_from_slice(piece.as_slice());
        }
        out
    }
}

/// A run of bytes that lies in a few pieces, read without gathering them:
/// a link header, then a packet's head and the slices of its payload.
#[derive(Clone, Copy, Default)]
pub struct View<'a> {
    pieces: [&'a [u8]; PIECES + 2],
    count: usize,
    len: usize,
}

impl<'a> View<'a> {
    /// `header`, then the bytes of `packet`.
    pub fn new(header: &'a [u8], packet: &'a Packet) -> View<'a> {
        let mut view = View::from(header);
        view.push(packet.head());
        for piece in packet.payload.pieces() {
            view.push(piece.as_slice());
        }
        view
    }

    fn push(&mut self, piece: &'a [u8]) {
        if !piece.is_empty() {
            self.pieces[self.count] = piece;
            self.count += 1;
            self.len += piece.len();
        }
    }

    pub fn pieces(&self) -> &[&'a [u8]] {
        &self.pieces[..self.count]
    }

    /// The bytes of the view in `range`, or those of them it has.
    pub fn slice(&self, range: Range<usize>) -> View<'a> {
        let mut view = View::default();
        let mut start = 0;
        for piece in &self.pieces[..self.count] {
            let from = range.start.saturating_sub(start).min(piece.len());
            let to = range.end.saturating_sub(start).min(piece.len());
            view.push(piece.get(from..to).unwrap_or_default());
            start += piece.len();
        }
        view
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The `width` bytes at `offset`, at most four, as a big-endian number;
    /// `None` when they pass the end.
    pub fn load(&self, offset: usize, width: usize) -> Option<u32> {
        if offset.checked_add(width)? > self.len {
            return None;
        }
        let (mut skip, mut left, mut value) = (offset, width, 0);
        for piece in &self.pieces[..self.count] {
            if skip >= piece.len() {
                skip -= piece.len();
                continue;
            }
            let take = left.min(piece.len() - skip);
            for &byte in &piece[skip..skip + take] {
                value = value << 8 | u32::from(byte);
            }
            left -= take;
            skip = 0;
            if left == 0 {
                break;
            }
        }
        Some(value)
    }

    /// A copy of the first `count` bytes, or of all when there are fewer.
    pub fn copy(&self, count: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(count.min(self.len));
        for piece in &self.pieces[..self.count] {
            let take = piece.len().min(count - out.len());
            out.extend_from_slice(&piece[..take]);
        }
        out
    }
}

impl<'a> From<&'a [u8]> for View<'a> {
    fn from(bytes: &'a [u8]) -> View<'a> {
        let mut view = View::default();
        view.push(bytes);
        view
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_reads_across_pieces() {
        let mut payload = Payload::new();
        payload.push(Bytes::copy_from(&[4]));
        payload.push(Bytes::copy_from(&[5, 6, 7]));
        let packet = Packet::new(&[2, 3], payload, Checksum::Valid);
        let view = View::new(&[0, 1], &packet);
        assert_eq!(view.len(), 8);
        assert_eq!(view.load(0, 2), Some(0x0001));
        assert_eq!(view.load(1, 4), Some(0x0102_0304));
        assert_eq!(view.load(3, 4), Some(0x0304_0506));
        assert_eq!(view.load(7, 1), Some(7));
        assert_eq!(view.load(7, 2), None);
        assert_eq!(view.load(8, 1), None);
        assert_eq!(view.load(usize::MAX, 4), None);
        assert_eq!(view.copy(5), [0, 1, 2, 3, 4]);
        assert_eq!(view.copy(100), [0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(View::default().load(0, 1), None);

        assert_eq!(view.slice(1..6).copy(100), [1, 2, 3, 4, 5]);
        assert_eq!(view.slice(5..100).load(0, 3), Some(0x05_0607));
        assert!(view.slice(8..9).is_empty());
        assert!(view.slice(Range { start: 5, end: 3 }).is_empty());
    }

    #[test]
    fn append_only_to_an_unshared_tail() {
        let mut vec = Vec::with_capacity(8);
        vec.extend_from_slice(b"ab");
        let mut bytes = Bytes::from_vec(vec);
        assert_eq!(bytes.append(b"cd"), 2);
        assert_eq!(bytes.as_slice(), b"abcd");
        let shared = bytes.clone();
        assert_eq!(bytes.append(b"ef"), 0);
        drop(shared);
        assert_eq!(bytes.append(b"efghij"), 4);
        assert_eq!(bytes.as_slice(), b"abcdefgh");
    }

    #[test]
    fn bytes_go_in_front() {
        let tail = Payload::from_bytes(Bytes::copy_from(&[9; 10]));
        for head in [0, 3, HEAD - 1, HEAD] {
            let mut packet = Packet::new(&[7; HEAD][..head], tail.clone(), Checksum::Valid);
            packet.prepend(&[1, 2]);
            let expected = [&[1, 2][..], &[7; HEAD][..head], &[9; 10]].concat();
            assert_eq!(packet.to_wire(), expected);
            packet.advance(2);
            assert_eq!(packet.to_wire(), expected[2..]);
            packet.advance(head + 1);
            assert_eq!(packet.to_wire(), [9; 9]);
        }
    }

    #[test]
    fn writing_to_the_front_leaves_the_payload_in_its_buffer() {
        let data: Vec<u8> = (0..200).collect();
        let wire = Bytes::from_vec(data.clone());
        let shared = wire.clone();
        let mut packet = Packet::from_wire(wire);
        packet.front_mut(28)[0] = 0xff;
        assert_eq!(packet.head().len(), 28);
        let payload = packet.payload.pieces()[0].as_slice().as_ptr();
        assert_eq!(payload, shared.as_slice()[28..].as_ptr());
        assert_eq!(shared.as_slice(), data);
        // More of it, then less than is there.
        packet.front_mut(40)[39] = 0xfe;
        assert_eq!(packet.front_mut(1).len(), 40);
        let mut expected = data.clone();
        (expected[0], expected[39]) = (0xff, 0xfe);
        assert_eq!(packet.to_wire(), expected);
        // Longer than a head: a copy while the buffer is shared, in place
        // once it is not.
        packet.front_mut(HEAD + 1)[HEAD] = 0xfd;
        expected[HEAD] = 0xfd;
        assert_eq!(packet.to_wire(), expected);
        assert_eq!(shared.as_slice(), data);
        let buffer = packet.front().as_ptr();
        packet.front_mut(HEAD + 2)[1] = 0xfc;
        assert_eq!(packet.front().as_ptr(), buffer);
        // Headers that span pieces.
        let mut payload = Payload::new();
        payload.push(Bytes::copy_from(&[1, 2]));
        payload.push(Bytes::copy_from(&[3, 4, 5]));
        let mut packet = Packet::new(&[0], payload, Checksum::Valid);
        assert_eq!(packet.front_mut(4), [0, 1, 2, 3]);
        assert_eq!(packet.payload.to_vec(), [4, 5]);
        assert_eq!(packet.front_mut(6), [0, 1, 2, 3, 4, 5]);
        assert!(packet.payload.is_empty());
    }

    #[test]
    fn payload_split_and_truncate() {
        let mut payload = Payload::new();
        payload.push(Bytes::copy_from(b"abc"));
        payload.push(Bytes::copy_from(b"defg"));
        assert_eq!(payload.split_off_front(2).to_vec(), b"cdefg");
        assert_eq!(payload.split_off_front(3).to_vec(), b"defg");
        payload.truncate(4);
        assert_eq!(payload.to_vec(), b"abcd");
        payload.truncate(3);
        assert_eq!(payload.pieces().len(), 1);
        assert_eq!(payload.len(), 3);
    }
}
