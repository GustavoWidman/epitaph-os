//! Packet memory: shared byte slices, payloads made of a few of them, and
//! packets that carry their headers inline.

use alloc::vec::Vec;
use core::ops::Range;

pub use buffer::Bytes;

use crate::charge::Charge;

/// The most slices one payload holds.
pub const PIECES: usize = 4;

/// A packet's data: up to [`PIECES`] slices, read in order.
#[derive(Clone, Default, Debug)]
pub struct Payload {
    pieces: [Bytes; PIECES],
    count: u32,
    len: u32,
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
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_full(&self) -> bool {
        self.pieces().len() == PIECES
    }

    /// Adds `bytes` at the end; false when the payload has no slot left.
    pub fn push(&mut self, bytes: Bytes) -> bool {
        if bytes.is_empty() {
            return true;
        }
        if self.is_full() {
            return false;
        }
        self.len += bytes.len() as u32;
        self.pieces[self.count as usize] = bytes;
        self.count += 1;
        true
    }

    pub fn pieces(&self) -> &[Bytes] {
        &self.pieces[..self.count as usize]
    }

    pub fn into_pieces(self) -> impl Iterator<Item = Bytes> {
        let count = self.count as usize;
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
        let mut left = count.min(self.len());
        self.len -= left as u32;
        let mut kept = 0;
        for index in 0..self.count as usize {
            let mut piece = core::mem::take(&mut self.pieces[index]);
            let skip = left.min(piece.len());
            left -= skip;
            piece.advance(skip);
            if !piece.is_empty() {
                self.pieces[kept] = piece;
                kept += 1;
            }
        }
        self.count = kept as u32;
    }

    /// Keeps the first `count` bytes.
    pub fn truncate(&mut self, count: usize) {
        let mut left = count;
        for index in 0..self.count as usize {
            let piece = &mut self.pieces[index];
            if left >= piece.len() {
                left -= piece.len();
                continue;
            }
            piece.truncate(left);
            let keep = if piece.is_empty() { index } else { index + 1 };
            for dropped in &mut self.pieces[keep..self.count as usize] {
                *dropped = Bytes::default();
            }
            self.count = keep as u32;
            break;
        }
        self.len = self.len().min(count) as u32;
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
        let mut out = alloc::vec![0; self.len()];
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

/// What an output queue needs from the sending socket. Rates are in
/// bytes per second and departure is an absolute monotonic time in ns.
#[derive(Clone, Copy, Debug)]
pub struct Transmit {
    pub rate: u64,
    pub departure: u64,
    pub priority: u32,
}

impl Default for Transmit {
    fn default() -> Self {
        Self {
            rate: u64::MAX,
            departure: 0,
            priority: 0,
        }
    }
}

/// A packet: its network and transport headers inline, its payload in
/// shared slices. A packet from the wire keeps everything in its payload
/// and no head, until something writes to its headers.
pub struct Packet {
    head: [u8; HEAD],
    head_len: u8,
    pub payload: Payload,
    pub checksum: Checksum,
    /// A super-segment's MSS, or the length of each of the datagrams that a
    /// UDP packet carries: the output path splits the packet into segments
    /// of this many payload bytes, by device segmentation offload or
    /// `gso::segment`.
    pub gso: Option<u16>,
    /// A transmit queue selected by the firewall, if the device has it.
    pub tx_queue: Option<u16>,
    pub transmit: Transmit,
    /// What it takes of the send buffer of its socket, while it waits for
    /// something that goes on without that socket and in bounded time.
    /// Whoever keeps it for longer lets go of this.
    pub charge: Option<Charge>,
}

// It is moved from hand to hand on its way.
const _: () = assert!(size_of::<Packet>() <= 248);

/// A copy takes nothing of the send buffer: one packet was sent.
impl Clone for Packet {
    fn clone(&self) -> Packet {
        Packet {
            head: self.head,
            head_len: self.head_len,
            payload: self.payload.clone(),
            checksum: self.checksum,
            gso: self.gso,
            tx_queue: self.tx_queue,
            transmit: self.transmit,
            charge: None,
        }
    }
}

impl Packet {
    /// A packet with `head` as its headers.
    pub fn new(head: &[u8], payload: Payload, checksum: Checksum) -> Packet {
        let mut packet = Packet {
            head: [0; HEAD],
            head_len: head.len() as u8,
            payload,
            checksum,
            gso: None,
            tx_queue: None,
            transmit: Transmit::default(),
            charge: None,
        };
        packet.head[..head.len()].copy_from_slice(head);
        packet
    }

    /// A packet as it came off a link: every byte in its payload.
    pub fn from_wire(bytes: Bytes) -> Packet {
        Packet::from_pieces(Payload::from_bytes(bytes))
    }

    /// [`Packet::from_wire`] for one that arrived in pieces, the first of
    /// which has all of its headers.
    pub fn from_pieces(pieces: Payload) -> Packet {
        Packet {
            head: [0; HEAD],
            head_len: 0,
            payload: pieces,
            checksum: Checksum::Unchecked,
            gso: None,
            tx_queue: None,
            transmit: Transmit::default(),
            charge: None,
        }
    }

    /// Leaves the charge to the last of `pieces`, which this packet was cut
    /// into and which go in order.
    pub fn leave_charge_to(&mut self, pieces: &mut [Packet]) {
        if let Some(last) = pieces.last_mut() {
            last.charge = self.charge.take();
        }
    }

    fn head_len(&self) -> usize {
        self.head_len.into()
    }

    pub fn head(&self) -> &[u8] {
        &self.head[..self.head_len()]
    }

    /// The packet's front to write to, with at least its first `len` bytes
    /// in it, which the packet must have. Headers that arrived in a shared
    /// buffer move into the head; the payload stays where it is, except
    /// behind headers longer than a head, when the whole packet is copied.
    pub fn front_mut(&mut self, len: usize) -> &mut [u8] {
        debug_assert!(len <= self.len());
        let head_len = self.head_len();
        if len <= head_len {
            return &mut self.head[..head_len];
        }
        if len <= HEAD {
            let missing = len - head_len;
            let mut at = head_len;
            for piece in self.payload.pieces() {
                let take = piece.len().min(len - at);
                self.head[at..at + take].copy_from_slice(&piece.as_slice()[..take]);
                at += take;
            }
            self.payload.advance(missing);
            self.head_len = len as u8;
            return &mut self.head[..len];
        }
        let whole = head_len == 0 && self.payload.pieces().len() == 1;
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
        let head_len = self.head_len();
        let len = head_len + bytes.len();
        if len > HEAD {
            let whole = [bytes, &self.to_wire()].concat();
            self.payload = Payload::from_bytes(Bytes::from_vec(whole));
            self.head_len = 0;
            return;
        }
        self.head.copy_within(..head_len, bytes.len());
        self.head[..bytes.len()].copy_from_slice(bytes);
        self.head_len = len as u8;
    }

    /// Drops the first `count` bytes.
    pub fn advance(&mut self, count: usize) {
        let head_len = self.head_len();
        let of_head = count.min(head_len);
        self.head.copy_within(of_head..head_len, 0);
        self.head_len -= of_head as u8;
        self.payload.advance(count - of_head);
    }

    pub fn len(&self) -> usize {
        self.head_len() + self.payload.len()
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
        if let Some(into_payload) = offset.checked_sub(self.head_len()) {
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
