//! Packet memory: shared byte slices, payloads made of a few of them, and
//! packets that carry their headers inline.

use alloc::vec::Vec;
use core::{mem, ops::Range};

pub use buffer::Bytes;

use crate::charge::Charge;

/// The most slices one payload holds, except one that [`Payload::extend`] made.
pub const PIECES: usize = 4;

/// The slices that a payload makes room for once it has more than
/// [`PIECES`]: about as many full Ethernet frames as one packet can be long.
const MANY: usize = 48;

/// A packet's data: a few slices, read in order.
#[derive(Clone, Default, Debug)]
pub struct Payload(Pieces);

/// The slices, and how many bytes they have together. Both numbers are small
/// ones, which fit beside what tells the two apart.
#[derive(Clone, Debug)]
enum Pieces {
    /// The first `count` of these.
    Few {
        pieces: [Bytes; PIECES],
        count: u8,
        len: u32,
    },
    Many {
        pieces: Vec<Bytes>,
        len: u32,
    },
}

impl Default for Pieces {
    fn default() -> Pieces {
        Pieces::Few {
            pieces: Default::default(),
            count: 0,
            len: 0,
        }
    }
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
        match self.0 {
            Pieces::Few { len, .. } | Pieces::Many { len, .. } => len as usize,
        }
    }

    fn set_len(&mut self, new: usize) {
        match &mut self.0 {
            Pieces::Few { len, .. } | Pieces::Many { len, .. } => *len = new as u32,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_full(&self) -> bool {
        self.pieces().len() >= PIECES
    }

    /// Adds `bytes` at the end; false when the payload has no slot left.
    pub fn push(&mut self, bytes: Bytes) -> bool {
        if bytes.is_empty() {
            return true;
        }
        let Pieces::Few { pieces, count, len } = &mut self.0 else {
            return false;
        };
        let Some(place) = pieces.get_mut(usize::from(*count)) else {
            return false;
        };
        *len += bytes.len() as u32;
        *place = bytes;
        *count += 1;
        true
    }

    /// Adds the slices of `other` at the end, however many there are then.
    /// Without memory for that it changes nothing and returns false.
    pub fn extend(&mut self, other: &Payload) -> bool {
        let added = other.pieces();
        let len = self.len();
        if self.pieces().len() + added.len() > PIECES && matches!(self.0, Pieces::Few { .. }) {
            let mut many = Vec::new();
            if many.try_reserve(MANY.max(PIECES + added.len())).is_err() {
                return false;
            }
            many.extend(self.pieces_mut().iter_mut().map(mem::take));
            self.0 = Pieces::Many {
                pieces: many,
                len: len as u32,
            };
        }
        match &mut self.0 {
            Pieces::Few { pieces, count, .. } => {
                let start = usize::from(*count);
                pieces[start..start + added.len()].clone_from_slice(added);
                *count += added.len() as u8;
            }
            Pieces::Many { pieces, .. } => {
                if pieces.try_reserve(added.len()).is_err() {
                    return false;
                }
                pieces.extend_from_slice(added);
            }
        }
        self.set_len(len + other.len());
        true
    }

    pub fn pieces(&self) -> &[Bytes] {
        match &self.0 {
            Pieces::Few { pieces, count, .. } => &pieces[..usize::from(*count)],
            Pieces::Many { pieces, .. } => pieces,
        }
    }

    fn pieces_mut(&mut self) -> &mut [Bytes] {
        match &mut self.0 {
            Pieces::Few { pieces, count, .. } => &mut pieces[..usize::from(*count)],
            Pieces::Many { pieces, .. } => pieces,
        }
    }

    pub fn into_pieces(self) -> impl Iterator<Item = Bytes> {
        let (few, count, many) = match self.0 {
            Pieces::Few { pieces, count, .. } => (pieces, count, Vec::new()),
            Pieces::Many { pieces, .. } => (Default::default(), 0, pieces),
        };
        few.into_iter().take(count.into()).chain(many)
    }

    /// The payload's bytes from `offset` on, sharing its slices.
    pub fn split_off_front(&self, offset: usize) -> Payload {
        self.part(offset..self.len())
    }

    /// The payload's bytes in `range`, or those of them it has, sharing its
    /// slices.
    pub fn part(&self, range: Range<usize>) -> Payload {
        let mut start = 0;
        let mut cut = self.pieces().iter().filter_map(|piece| {
            let from = range.start.saturating_sub(start).min(piece.len());
            let to = range.end.saturating_sub(start).min(piece.len());
            start += piece.len();
            (from < to).then(|| piece.slice(from..to))
        });
        let mut part = Payload::new();
        for piece in cut.by_ref().take(PIECES) {
            part.push(piece);
        }
        if let Some(fifth) = cut.next() {
            let mut many = Vec::with_capacity(self.pieces().len());
            many.extend(part.into_pieces());
            many.push(fifth);
            many.extend(cut);
            let len = many.iter().map(Bytes::len).sum::<usize>() as u32;
            part = Payload(Pieces::Many { pieces: many, len });
        }
        part
    }

    /// Drops the first `count` bytes.
    pub fn advance(&mut self, count: usize) {
        let mut left = count.min(self.len());
        self.set_len(self.len() - left);
        let mut gone = 0;
        for piece in self.pieces_mut() {
            if left < piece.len() {
                piece.advance(left);
                break;
            }
            left -= piece.len();
            gone += 1;
        }
        match &mut self.0 {
            Pieces::Few { pieces, count, .. } => {
                pieces[..gone].fill_with(Bytes::default);
                pieces[..usize::from(*count)].rotate_left(gone);
                *count -= gone as u8;
            }
            Pieces::Many { pieces, .. } => drop(pieces.drain(..gone)),
        }
    }

    /// Keeps the first `count` bytes.
    pub fn truncate(&mut self, count: usize) {
        let mut left = count;
        let mut kept = 0;
        for piece in self.pieces_mut() {
            if left == 0 {
                break;
            }
            piece.truncate(left);
            left -= piece.len();
            kept += 1;
        }
        match &mut self.0 {
            Pieces::Few { pieces, count, .. } => {
                pieces[kept..usize::from(*count)].fill_with(Bytes::default);
                *count = kept as u8;
            }
            Pieces::Many { pieces, .. } => pieces.truncate(kept),
        }
        self.set_len(self.len().min(count));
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

    /// Copies the payload into one slice if it has more than [`PIECES`].
    pub fn gather(&mut self) {
        if self.pieces().len() > PIECES {
            *self = Payload::from_bytes(self.contiguous());
        }
    }

    /// The payload as one slice, copying only when it spans several.
    pub fn contiguous(&self) -> Bytes {
        match self.pieces() {
            [] => Bytes::default(),
            [piece] => piece.clone(),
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
    /// The CPU whose queue a card with several takes, if not that of the one
    /// that sends.
    pub cpu: Option<u16>,
}

impl Default for Transmit {
    fn default() -> Self {
        Self {
            rate: u64::MAX,
            departure: 0,
            priority: 0,
            cpu: None,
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
    /// The segments of a super-segment over IPv4 all have its id. They count up
    /// from it otherwise.
    pub same_id: bool,
    /// A transmit queue selected by the firewall, if the device has it.
    pub tx_queue: Option<u16>,
    /// How many tunnels it entered since this machine made or received it.
    pub nested: u8,
    inner: u8,
    pub transmit: Transmit,
    /// What it takes of the send buffer of its socket, while it waits for
    /// something that goes on without that socket and in bounded time.
    /// Whoever keeps it for longer lets go of this.
    pub charge: Option<Charge>,
}

// It is moved from hand to hand on its way.
const _: () = assert!(size_of::<Packet>() <= 248);

/// Nothing at all, which stays where a packet was that went on.
impl Default for Packet {
    fn default() -> Packet {
        Packet::new(&[], Payload::new(), Checksum::Unchecked)
    }
}

/// A copy takes nothing of the send buffer: one packet was sent.
impl Clone for Packet {
    fn clone(&self) -> Packet {
        Packet {
            head: self.head,
            head_len: self.head_len,
            payload: self.payload.clone(),
            checksum: self.checksum,
            gso: self.gso,
            same_id: self.same_id,
            tx_queue: self.tx_queue,
            nested: self.nested,
            inner: self.inner,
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
            same_id: false,
            tx_queue: None,
            nested: 0,
            inner: 0,
            transmit: Transmit::default(),
            charge: None,
        };
        packet.head[..head.len()].copy_from_slice(head);
        packet
    }

    /// Takes the packet from where it was, and leaves nothing at all there.
    /// [`mem::take`] has the new one on the stack next to the old one.
    pub fn take(&mut self) -> Packet {
        Packet {
            head: self.head,
            head_len: mem::take(&mut self.head_len),
            payload: mem::take(&mut self.payload),
            checksum: mem::replace(&mut self.checksum, Checksum::Unchecked),
            gso: self.gso.take(),
            same_id: mem::take(&mut self.same_id),
            tx_queue: self.tx_queue.take(),
            nested: mem::take(&mut self.nested),
            inner: mem::take(&mut self.inner),
            transmit: mem::take(&mut self.transmit),
            charge: self.charge.take(),
        }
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
            same_id: false,
            tx_queue: None,
            nested: 0,
            inner: 0,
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

    /// Where the IP header starts that `checksum` and `gso` are about: that
    /// of the packet inside, for one that a tunnel sent with something left
    /// to do, and the front for every other.
    #[inline]
    pub fn inner(&self) -> usize {
        let inner = usize::from(self.inner);
        debug_assert!(
            inner == 0
                || self.checksum == Checksum::Missing
                    && self
                        .front()
                        .get(inner)
                        .is_some_and(|b| matches!(b >> 4, 4 | 6)),
            "no packet inside at {inner}"
        );
        inner
    }

    /// Puts the header `bytes` of a tunnel in front. A checksum that is
    /// missing and a super-segment stay those of what is inside.
    pub fn enclose(&mut self, bytes: &[u8]) {
        let starts = self.inner == 0 && self.checksum == Checksum::Missing;
        if self.head_len == 0 && self.checksum == Checksum::Missing {
            // Whoever does what is left finds all headers in one piece.
            let room = HEAD.saturating_sub(bytes.len());
            self.front_mut(self.front().len().min(room));
        }
        self.prepend(bytes);
        if starts {
            self.inner = bytes.len() as u8;
        }
    }

    /// The bytes `range` of a packet that a tunnel sent, as a packet: what
    /// was left to do for the packet inside still is, if that is in there.
    pub fn take_out(&self, range: Range<usize>) -> Packet {
        if self.inner() == 0 || self.inner() < range.start {
            let mut payload = self.tail(range.start.min(self.len()));
            payload.truncate(range.len());
            return Packet::from_pieces(payload);
        }
        let mut packet = Packet {
            tx_queue: None,
            nested: 0,
            transmit: Transmit::default(),
            ..self.clone()
        };
        packet.advance(range.start);
        packet
            .payload
            .truncate(range.len().saturating_sub(packet.head_len()));
        packet
    }

    /// Says that the checksum is in its field, so that nothing is left to do
    /// for what is inside.
    pub(crate) fn set_finished(&mut self) {
        self.checksum = Checksum::Valid;
        self.inner = 0;
    }

    /// Makes it one of the pieces of `whole`, which start with the same
    /// headers.
    pub(crate) fn set_piece_of(&mut self, whole: &Packet) {
        self.inner = whole.inner;
        self.same_id = whole.same_id;
        self.tx_queue = whole.tx_queue;
        self.nested = whole.nested;
        self.transmit = whole.transmit;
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
        if !whole || self.payload.pieces_mut()[0].unshared().is_none() {
            self.payload = Payload::from_bytes(Bytes::from_vec(self.to_wire()));
            self.head_len = 0;
        }
        self.payload.pieces_mut()[0]
            .unshared()
            .expect("a buffer of one owner")
    }

    /// Puts `bytes`, a few, in front.
    pub fn prepend(&mut self, bytes: &[u8]) {
        if self.inner != 0 {
            self.inner += bytes.len() as u8;
        }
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
        self.inner = usize::from(self.inner).saturating_sub(count) as u8;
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
        if tail.extend(&self.payload) {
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

/// A run of bytes that lies in several pieces, read without gathering them:
/// a link header, then a packet's head and the slices of its payload.
#[derive(Clone, Copy, Default)]
pub struct View<'a> {
    front: [&'a [u8]; 2],
    payload: &'a [Bytes],
    /// Where the view starts in these, and how long it is.
    start: usize,
    len: usize,
}

impl<'a> View<'a> {
    /// `header`, then the bytes of `packet`.
    pub fn new(header: &'a [u8], packet: &'a Packet) -> View<'a> {
        View {
            front: [header, packet.head()],
            payload: packet.payload.pieces(),
            start: 0,
            len: header.len() + packet.len(),
        }
    }

    pub fn pieces(&self) -> impl Iterator<Item = &'a [u8]> {
        let (mut skip, mut left) = (self.start, self.len);
        let payload = self.payload.iter().map(Bytes::as_slice);
        self.front
            .into_iter()
            .chain(payload)
            .filter_map(move |piece| {
                let from = skip.min(piece.len());
                let to = from + left.min(piece.len() - from);
                skip -= from;
                left -= to - from;
                (from < to).then(|| &piece[from..to])
            })
    }

    /// The bytes of the view in `range`, or those of them it has.
    pub fn slice(&self, range: Range<usize>) -> View<'a> {
        let start = range.start.min(self.len);
        View {
            start: self.start + start,
            len: range.end.min(self.len).saturating_sub(start),
            ..*self
        }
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
        for piece in self.pieces() {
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
        for piece in self.pieces() {
            let take = piece.len().min(count - out.len());
            out.extend_from_slice(&piece[..take]);
        }
        out
    }
}

impl<'a> From<&'a [u8]> for View<'a> {
    fn from(bytes: &'a [u8]) -> View<'a> {
        View {
            front: [bytes, &[]],
            len: bytes.len(),
            ..View::default()
        }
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

    /// Whatever is done to a payload, its bytes are those of a plain vector
    /// that the same is done to, with few slices and with many.
    #[test]
    fn many_pieces_read_as_few() {
        let mut state = 1u32;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as usize % below
        };
        for count in 0..3 * PIECES {
            for _ in 0..200 {
                let (mut payload, mut plain) = (Payload::new(), Vec::new());
                for index in 0..count {
                    let bytes = alloc::vec![index as u8 + 1; 1 + random(5)];
                    plain.extend_from_slice(&bytes);
                    assert!(payload.extend(&Payload::from_bytes(Bytes::from_vec(bytes))));
                }
                assert_eq!(payload.pieces().len(), count);
                let (a, b) = (random(plain.len() + 2), random(plain.len() + 2));
                let wanted = &plain[a.min(b).min(plain.len())..b.min(plain.len())];
                let part = payload.part(a..b);
                assert_eq!(
                    (part.to_vec().as_slice(), part.len()),
                    (wanted, wanted.len())
                );
                assert!(part.pieces().iter().all(|piece| !piece.is_empty()));
                let packet = Packet::new(&[9; 7], payload.clone(), Checksum::Valid);
                let whole = [&[8, 8][..], &[9; 7], &plain].concat();
                let view = View::new(&[8, 8], &packet);
                assert_eq!(view.copy(usize::MAX), whole);
                let slice = view.slice(a..b);
                let wanted = &whole[a.min(b)..b];
                assert_eq!(slice.copy(usize::MAX), wanted);
                assert_eq!(slice.len(), wanted.len());
                assert_eq!(packet.tail(3).to_vec(), whole[5..]);
                match random(2) {
                    0 => {
                        payload.advance(a);
                        plain.drain(..a.min(plain.len()));
                    }
                    _ => {
                        payload.truncate(a);
                        plain.truncate(a);
                    }
                }
                assert_eq!(
                    (payload.to_vec(), payload.len()),
                    (plain.clone(), plain.len())
                );
                assert!(payload.pieces().iter().all(|piece| !piece.is_empty()));
                assert_eq!(payload.contiguous().as_slice(), plain);
                let pieces: Vec<Bytes> = payload.into_pieces().collect();
                assert_eq!(pieces.iter().map(Bytes::len).sum::<usize>(), plain.len());
            }
        }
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

    #[test]
    fn a_packet_that_was_taken_leaves_nothing() {
        let bytes = Bytes::from_vec(alloc::vec![7; 9]);
        let mut packet = Packet::new(&[1, 2, 3], Payload::from_bytes(bytes), Checksum::Missing);
        packet.gso = Some(4);
        packet.same_id = true;
        packet.tx_queue = Some(5);
        packet.nested = 6;
        packet.transmit.priority = 8;
        let taken = packet.take();
        assert_eq!((taken.head(), taken.len()), (&[1, 2, 3][..], 12));
        assert_eq!((taken.checksum, taken.gso), (Checksum::Missing, Some(4)));
        assert_eq!((taken.same_id, taken.tx_queue), (true, Some(5)));
        assert_eq!((taken.nested, taken.transmit.priority), (6, 8));
        assert_eq!((packet.head(), packet.len()), (&[][..], 0));
        assert_eq!((packet.checksum, packet.gso), (Checksum::Unchecked, None));
        assert_eq!((packet.same_id, packet.tx_queue), (false, None));
        assert_eq!((packet.nested, packet.transmit.priority), (0, 0));
    }
}
