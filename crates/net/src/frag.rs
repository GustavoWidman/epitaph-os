//! IPv4 fragmentation, and reassembly, which is bounded so that a hostile
//! sender cannot grow it without limit: a cap on datagrams in progress and
//! on the bytes they hold, a timeout, and overlapping fragments dropping
//! their datagram, as Linux does.

use alloc::vec::Vec;
use core::{net::Ipv4Addr, time::Duration};

use crate::{
    bytes::{Bytes, Checksum, Packet, HEAD},
    checksum,
    ip::Datagram as Fragment,
    time::Instant,
    wire::{ipv4, Malformed},
};

/// Cuts an IPv4 packet into fragments that fit a link of `mtu` bytes. The
/// fragments share the packet's payload and carry `id`, unless the packet
/// is a fragment itself and so has one. A transport checksum has to be in
/// its field: a fragment's receiver can't compute it.
pub fn fragment(packet: &Packet, mtu: usize, id: u16) -> Result<Vec<Packet>, Malformed> {
    let front = packet.front();
    let header = ipv4::Header::parse_unchecked(front, packet.len())?;
    let header_len = header.header_len;
    let room = mtu.saturating_sub(header_len) / 8 * 8;
    if room == 0 || packet.checksum == Checksum::Missing {
        return Err(Malformed::BadField);
    }
    let mut first = [0u8; HEAD];
    first[..header_len].copy_from_slice(&front[..header_len]);
    if !header.is_fragment() {
        first[4..6].copy_from_slice(&id.to_be_bytes());
    }
    let mut later = first;
    keep_copied_options(&mut later[ipv4::HEADER..header_len]);
    let data = packet.tail(header_len);
    let length = header.total_len - header_len;
    // The header of the upper layer stays in the front of the packet that
    // has it, where everything looks for it.
    let upper = front.len().min(HEAD).min(header.total_len) - header_len;
    first[header_len..header_len + upper].copy_from_slice(&front[header_len..header_len + upper]);
    let mut fragments = Vec::with_capacity(length.div_ceil(room).max(1));
    let mut offset = 0;
    loop {
        let take = room.min(length - offset);
        let last = offset + take == length;
        let head = if offset == 0 { &mut first } else { &mut later };
        let head = &mut head[..header_len];
        head[2..4].copy_from_slice(&((header_len + take) as u16).to_be_bytes());
        let mut flags = ((header.fragment_offset + offset) / 8) as u16;
        if !last || header.more_fragments {
            flags |= ipv4::MORE_FRAGMENTS;
        }
        head[6..8].copy_from_slice(&flags.to_be_bytes());
        head[10..12].fill(0);
        let sum = checksum::of(head);
        head[10..12].copy_from_slice(&sum.to_be_bytes());
        let upper = if offset == 0 { upper.min(take) } else { 0 };
        let mut payload = data.split_off_front(offset + upper);
        payload.truncate(take - upper);
        let head = match offset {
            0 => &first[..header_len + upper],
            _ => &later[..header_len],
        };
        let mut part = Packet::new(head, payload, Checksum::Unchecked);
        part.tx_queue = packet.tx_queue;
        part.transmit = packet.transmit;
        fragments.push(part);
        offset += take;
        if last {
            return Ok(fragments);
        }
    }
}

/// Blanks the options that only the first fragment carries, RFC 791: those
/// without the copied flag.
fn keep_copied_options(options: &mut [u8]) {
    const END: u8 = 0;
    const NOP: u8 = 1;
    let mut at = 0;
    while at < options.len() {
        let length = match options[at] {
            END => return,
            NOP => 1,
            _ => match options.get(at + 1) {
                Some(&length) if length >= 2 => usize::from(length),
                _ => return,
            },
        };
        let end = (at + length).min(options.len());
        if options[at] & 0x80 == 0 {
            options[at..end].fill(NOP);
        }
        at = end;
    }
}

/// How long a datagram may wait for its missing fragments, Linux's
/// `ipfrag_time`.
pub const TIMEOUT: Duration = Duration::from_secs(30);
/// The most datagrams in progress at once.
pub const MAX_DATAGRAMS: usize = 64;
/// The most fragment bytes held at once, Linux's `ipfrag_high_thresh`.
pub const MAX_BYTES: usize = 4 << 20;
/// The most fragments one datagram may arrive in.
const MAX_FRAGMENTS: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    id: u16,
}

struct Datagram {
    key: Key,
    /// The first fragment's header, once it has arrived.
    first: Option<ipv4::Header>,
    /// The fragments' data by offset, without overlaps.
    pieces: Vec<(usize, Bytes)>,
    /// The data's whole length, once the last fragment has arrived.
    total: Option<usize>,
    held: usize,
    expires: Instant,
}

/// Datagrams being put back together.
#[derive(Default)]
pub struct Reassembler {
    datagrams: Vec<Datagram>,
    /// Datagrams discarded when the timeout elapsed.
    pub timeouts: u64,
    /// Reassemblies abandoned because fragments partly overlap.
    pub overlaps: u64,
    held: usize,
}

impl Reassembler {
    pub const fn new() -> Reassembler {
        Reassembler {
            datagrams: Vec::new(),
            timeouts: 0,
            overlaps: 0,
            held: 0,
        }
    }

    /// Bytes of fragment data held.
    pub fn held(&self) -> usize {
        self.held
    }

    pub fn in_progress(&self) -> usize {
        self.datagrams.len()
    }

    /// Takes one fragment; returns the whole datagram as a packet once its
    /// last missing piece arrives.
    pub fn insert(
        &mut self,
        now: Instant,
        fragment: &Fragment,
    ) -> Result<Option<Packet>, Malformed> {
        self.expire(now);
        let packet = &fragment.packet;
        let header = ipv4::Header::parse_unchecked(packet.front(), packet.len())?;
        let mut data = packet.tail(header.header_len);
        let length = header.total_len - header.header_len;
        data.truncate(length);
        let data = data.contiguous();
        let offset = header.fragment_offset;
        let end = offset + length;
        // Every fragment but the last carries a multiple of eight bytes,
        // and none reaches past the largest datagram.
        if (header.more_fragments && !length.is_multiple_of(8))
            || end + ipv4::HEADER > ipv4::MAX_DATAGRAM
        {
            return Err(Malformed::BadField);
        }
        if length == 0 {
            return Err(Malformed::BadField);
        }
        let key = Key {
            src: header.src,
            dst: header.dst,
            protocol: header.protocol,
            id: header.id,
        };
        let index = match self.datagrams.iter().position(|d| d.key == key) {
            Some(index) => index,
            None => {
                if self.datagrams.len() == MAX_DATAGRAMS {
                    self.evict_oldest();
                }
                self.datagrams.push(Datagram {
                    key,
                    first: None,
                    pieces: Vec::new(),
                    total: None,
                    held: 0,
                    expires: now + TIMEOUT,
                });
                self.datagrams.len() - 1
            }
        };
        while self.held + data.len() > MAX_BYTES && self.datagrams.len() > 1 {
            let oldest = self.oldest_other_than(index);
            self.remove(oldest);
        }
        let index = self
            .datagrams
            .iter()
            .position(|d| d.key == key)
            .expect("the datagram stays");
        if self.held + data.len() > MAX_BYTES {
            self.remove(index);
            return Err(Malformed::BadField);
        }
        let datagram = &mut self.datagrams[index];
        let overlap = datagram
            .pieces
            .iter()
            .find(|(start, piece)| offset < start + piece.len() && *start < end);
        if let Some((start, piece)) = overlap {
            // A fragment entirely contained in one we have is a duplicate.
            if offset < *start || end > *start + piece.len() {
                self.overlaps += 1;
            }
        }
        let conflict = datagram.pieces.len() == MAX_FRAGMENTS
            || overlap.is_some()
            || match (header.more_fragments, datagram.total) {
                (false, Some(total)) => total != end,
                (false, None) => datagram.pieces.iter().any(|(s, p)| s + p.len() > end),
                (true, Some(total)) => end > total,
                (true, None) => false,
            };
        if conflict {
            self.remove(index);
            return Err(Malformed::BadField);
        }
        if !header.more_fragments {
            datagram.total = Some(end);
        }
        if offset == 0 {
            datagram.first = Some(header);
        }
        let at = datagram
            .pieces
            .partition_point(|(start, _)| *start < offset);
        datagram.held += data.len();
        self.held += data.len();
        datagram.pieces.insert(at, (offset, data));
        let complete = match (datagram.first, datagram.total) {
            (Some(_), Some(total)) => {
                datagram.pieces.iter().map(|(_, p)| p.len()).sum::<usize>() == total
            }
            _ => false,
        };
        if !complete {
            return Ok(None);
        }
        let datagram = self.remove(index);
        let first = datagram.first.expect("complete");
        let total = datagram.total.expect("complete");
        let mut bytes = alloc::vec![0u8; ipv4::HEADER + total];
        ipv4::Header {
            header_len: ipv4::HEADER,
            total_len: ipv4::HEADER + total,
            more_fragments: false,
            fragment_offset: 0,
            ..first
        }
        .emit(&mut bytes);
        for (offset, piece) in &datagram.pieces {
            let at = ipv4::HEADER + offset;
            bytes[at..at + piece.len()].copy_from_slice(piece.as_slice());
        }
        Ok(Some(Packet::from_wire(Bytes::from_vec(bytes))))
    }

    /// Drops datagrams whose time is up.
    pub fn expire(&mut self, now: Instant) {
        while let Some(index) = self.datagrams.iter().position(|d| d.expires <= now) {
            self.remove(index);
            self.timeouts += 1;
        }
    }

    fn oldest_other_than(&self, keep: usize) -> usize {
        (0..self.datagrams.len())
            .filter(|&index| index != keep)
            .min_by_key(|&index| self.datagrams[index].expires)
            .expect("another datagram")
    }

    fn evict_oldest(&mut self) {
        if let Some(index) = (0..self.datagrams.len()).min_by_key(|&i| self.datagrams[i].expires) {
            self.remove(index);
        }
    }

    fn remove(&mut self, index: usize) -> Datagram {
        let datagram = self.datagrams.swap_remove(index);
        self.held -= datagram.held;
        datagram
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bytes::Payload, ip};
    use alloc::vec;

    fn fragment(id: u16, offset: usize, data: &[u8], more: bool) -> Fragment {
        let header = ipv4::Header {
            tos: 0,
            header_len: ipv4::HEADER,
            total_len: ipv4::HEADER + data.len(),
            id,
            dont_fragment: false,
            more_fragments: more,
            fragment_offset: offset,
            ttl: 64,
            protocol: 17,
            src: Ipv4Addr::new(10, 0, 0, 1),
            dst: Ipv4Addr::new(10, 0, 0, 2),
        };
        let mut head = [0u8; ipv4::HEADER];
        header.emit(&mut head);
        let mut wire = head.to_vec();
        wire.extend_from_slice(data);
        let fragment = ip::parse(Packet::from_wire(Bytes::from_vec(wire))).unwrap();
        assert!(fragment.fragment);
        fragment
    }

    /// Fragments for a link of `mtu` bytes, each again for one of `next`,
    /// put back together out of order.
    fn round_trip(packet: &Packet, mtu: usize, next: usize) -> Packet {
        let mut pieces = Vec::new();
        for piece in fragment_for(packet, mtu) {
            pieces.extend(fragment_for(&piece, next));
        }
        let mut reassembler = Reassembler::new();
        pieces.reverse();
        let count = pieces.len();
        for (index, piece) in pieces.into_iter().enumerate() {
            let piece = ip::parse(Packet::from_wire(Bytes::from_vec(piece.to_wire()))).unwrap();
            assert!(piece.fragment && !piece.dont_fragment);
            if let Some(whole) = reassembler.insert(Instant(0), &piece).unwrap() {
                assert_eq!(index + 1, count);
                return whole;
            }
        }
        panic!("pieces are missing");
    }

    fn fragment_for(packet: &Packet, mtu: usize) -> Vec<Packet> {
        let fragments = super::fragment(packet, mtu, 77).unwrap();
        assert!(fragments.iter().all(|f| f.len() <= mtu));
        fragments
    }

    /// What a cut packet's receiver and the rules on its way look for is in
    /// the front, also of one that came in one buffer.
    #[test]
    fn ports_stay_in_the_front() {
        let route = ip::Route {
            src: Ipv4Addr::new(10, 0, 0, 1).into(),
            dst: Ipv4Addr::new(10, 0, 0, 2).into(),
            ttl: 9,
            tos: 0,
            dont_fragment: false,
            offload: false,
        };
        let header = [0, 1, 0, 2, 0x07, 0xd8, 0, 0];
        let data = Payload::from_bytes(Bytes::from_vec(vec![5; 2000]));
        let built = ip::build(&route, ip::UDP, &header, 6, data);
        let written = Packet::from_wire(Bytes::from_vec(built.to_wire()));
        for packet in [built, written] {
            let [whole] = &fragment_for(&packet, 3000)[..] else {
                panic!("one packet");
            };
            let datagram = ip::parse(whole.clone()).unwrap();
            let (udp, data) = datagram.udp().unwrap();
            assert_eq!((udp.src_port, udp.dst_port), (1, 2));
            assert_eq!(data.to_vec(), vec![5; 2000]);
            let first = ip::parse(fragment_for(&packet, 1000).remove(0)).unwrap();
            assert_eq!(first.upper_front()[..4], header[..4]);
        }
    }

    #[test]
    fn fragments_come_back_together() {
        let route = ip::Route {
            src: Ipv4Addr::new(10, 0, 0, 1).into(),
            dst: Ipv4Addr::new(10, 0, 0, 2).into(),
            ttl: 9,
            tos: 4,
            dont_fragment: true,
            offload: false,
        };
        let body = data(5000);
        let mut payload = Payload::new();
        for piece in body.chunks(1250) {
            assert!(payload.push(Bytes::copy_from(piece)));
        }
        // Headers apart from a full payload, and the packet as one buffer.
        let built = ip::build(&route, ip::UDP, &[1, 2, 3, 4, 19, 144, 0, 0], 6, payload);
        let wire = Packet::from_wire(Bytes::from_vec(built.to_wire()));
        for packet in [built, wire] {
            let whole = round_trip(&packet, 1500, 576);
            let whole = ip::parse(whole).unwrap();
            assert_eq!((whole.ttl, whole.tos, whole.fragment), (9, 4, false));
            assert_eq!(whole.udp().unwrap().1.to_vec(), body);
        }
        let missing = ip::build(
            &ip::Route {
                dont_fragment: true,
                offload: true,
                ..route
            },
            ip::UDP,
            &[0; 8],
            6,
            Payload::new(),
        );
        assert!(super::fragment(&missing, 1500, 1).is_err());
        // No room for eight bytes of data.
        let packet = ip::build(&route, ip::UDP, &[0; 8], 6, Payload::new());
        assert!(super::fragment(&packet, 27, 1).is_err());
    }

    #[test]
    fn only_copied_options_repeat() {
        // Record route, not copied; router alert, copied.
        let options = [7, 7, 4, 0, 0, 0, 0, 148, 4, 0, 0, 0];
        let mut wire = fragment(1, 0, &data(104), true).packet.to_wire();
        wire[6..8].fill(0);
        wire.splice(20..20, options);
        wire[0] = 0x48;
        wire[2..4].copy_from_slice(&136u16.to_be_bytes());
        wire[10..12].fill(0);
        let sum = checksum::of(&wire[..32]);
        wire[10..12].copy_from_slice(&sum.to_be_bytes());
        let packet = Packet::from_wire(Bytes::from_vec(wire));
        let fragments = fragment_for(&packet, 32 + 64);
        assert_eq!(fragments.len(), 2);
        assert_eq!(fragments[0].head()[20..32], options);
        let repeated = [1, 1, 1, 1, 1, 1, 1, 148, 4, 0, 0, 0];
        assert_eq!(fragments[1].head()[20..32], repeated);
    }

    fn data(length: usize) -> Vec<u8> {
        (0..length).map(|i| (i * 7 + i / 256) as u8).collect()
    }

    #[test]
    fn reassembles_in_any_order() {
        let whole = data(3000);
        let pieces = [(0, 1200, true), (1200, 1200, true), (2400, 600, false)];
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0], [2, 0, 1]] {
            let mut reassembler = Reassembler::new();
            let mut result = None;
            for (step, &index) in order.iter().enumerate() {
                let (offset, length, more) = pieces[index];
                let piece = fragment(9, offset, &whole[offset..offset + length], more);
                let out = reassembler.insert(Instant(0), &piece).unwrap();
                assert_eq!(out.is_some(), step == 2);
                result = out;
            }
            let datagram = ip::parse(result.unwrap()).unwrap();
            assert!(!datagram.fragment);
            assert_eq!(datagram.end, ipv4::HEADER + 3000);
            assert_eq!(datagram.upper_payload().to_vec(), whole);
            assert_eq!(reassembler.held(), 0);
            assert_eq!(reassembler.in_progress(), 0);
        }
    }

    #[test]
    fn overlaps_drop_the_datagram() {
        let whole = data(2000);
        let mut reassembler = Reassembler::new();
        let piece = fragment(1, 0, &whole[..1000], true);
        assert!(reassembler.insert(Instant(0), &piece).unwrap().is_none());
        let piece = fragment(1, 992, &whole[992..2000], false);
        assert!(reassembler.insert(Instant(0), &piece).is_err());
        assert_eq!(reassembler.overlaps, 1);
        assert_eq!(reassembler.in_progress(), 0);
        assert_eq!(reassembler.held(), 0);
    }

    #[test]
    fn bad_lengths_are_refused() {
        let mut reassembler = Reassembler::new();
        // Not a multiple of eight before the last fragment.
        let piece = fragment(2, 0, &data(100), true);
        assert!(reassembler.insert(Instant(0), &piece).is_err());
        // Past the largest datagram.
        let piece = fragment(2, 65528, &data(16), false);
        assert!(reassembler.insert(Instant(0), &piece).is_err());
        // Two different ends.
        let piece = fragment(3, 800, &data(200), false);
        assert!(reassembler.insert(Instant(0), &piece).unwrap().is_none());
        let piece = fragment(3, 1600, &data(200), false);
        assert!(reassembler.insert(Instant(0), &piece).is_err());
        assert_eq!(reassembler.in_progress(), 0);
    }

    #[test]
    fn bounded_by_count_bytes_and_time() {
        let mut reassembler = Reassembler::new();
        let filler = data(1480);
        for id in 0..1000u16 {
            let piece = fragment(id, 0, &filler, true);
            reassembler.insert(Instant(0), &piece).unwrap();
            assert!(reassembler.in_progress() <= MAX_DATAGRAMS);
        }
        // Many fragments of one datagram stop at the byte and count caps.
        let mut reassembler = Reassembler::new();
        let mut refused = false;
        for index in 0..4000usize {
            let piece = fragment(77, index * 1480, &filler, true);
            match reassembler.insert(Instant(0), &piece) {
                Ok(_) => assert!(reassembler.held() <= MAX_BYTES),
                Err(_) => refused = true,
            }
            if index * 1480 + 1480 + 20 > 65535 {
                break;
            }
        }
        assert!(refused);
        let piece = fragment(5, 0, &filler, true);
        reassembler.insert(Instant(0), &piece).unwrap();
        let pending = reassembler.in_progress();
        reassembler.expire(Instant(0) + TIMEOUT);
        assert_eq!(reassembler.timeouts, pending as u64);
        assert_eq!(reassembler.in_progress(), 0);
        assert_eq!(reassembler.held(), 0);
    }
}
