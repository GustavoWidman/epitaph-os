//! Fragmentation, and reassembly, which is bounded so that a hostile sender
//! cannot grow it without limit: a cap on datagrams in progress and on the
//! bytes they hold, a timeout, and overlapping fragments dropping their
//! datagram, as Linux does. An exact copy of a fragment, which the network can
//! make, is none of those: RFC 8200 section 4.5.

use alloc::{boxed::Box, vec::Vec};
use core::{
    net::IpAddr,
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};

use crate::{
    bytes::{Bytes, Checksum, Packet, HEAD},
    checksum,
    ip::Datagram as Fragment,
    time::Instant,
    wire::{ipv4, ipv6, protocol, tcp, Malformed},
};

/// The ids of the fragments that a machine sends over IPv4, in an order that
/// only it knows: who sees one can tell neither the next, to spoil or forge a
/// datagram of others with it (RFC 7739), nor how many went between two. An
/// id comes back only when all others were given.
pub struct Ids {
    /// Random bytes, a table of 256 to each round of a Feistel network on the
    /// count.
    tables: Box<[u8]>,
    count: AtomicU16,
}

impl Ids {
    /// How many random bytes it takes, for eight rounds.
    pub const SEED: usize = 8 * 256;

    pub fn new(seed: Box<[u8]>) -> Ids {
        assert_eq!(seed.len(), Ids::SEED);
        Ids {
            tables: seed,
            count: AtomicU16::new(0),
        }
    }

    pub fn next(&self) -> u16 {
        let count = self.count.fetch_add(1, Ordering::Relaxed);
        let [mut left, mut right] = count.to_be_bytes();
        for table in self.tables.as_chunks::<256>().0 {
            (left, right) = (right, left ^ table[usize::from(right)]);
        }
        u16::from_be_bytes([left, right])
    }
}

/// Cuts a packet into fragments that fit a link of `mtu` bytes. The fragments
/// share the packet's payload and carry `id`, of which IPv4 takes the lower
/// half, unless the packet is a fragment itself and so has one. A transport
/// checksum has to be in its field: a fragment's receiver can't compute it.
pub fn fragment(packet: &Packet, mtu: usize, id: u32) -> Result<Vec<Packet>, Malformed> {
    match packet.front().first().ok_or(Malformed::Truncated)? >> 4 {
        4 => fragment_v4(packet, mtu, id as u16),
        _ => fragment_v6(packet, mtu, id),
    }
}

fn fragment_v6(packet: &Packet, mtu: usize, id: u32) -> Result<Vec<Packet>, Malformed> {
    let front = packet.front();
    let header = ipv6::Header::parse(front, packet.len())?;
    // Every router on the way reads what comes before the Fragment header.
    let (for_routers, named_at) = ipv6::for_routers(front)?;
    let headers = for_routers + ipv6::FRAGMENT;
    let room = mtu.saturating_sub(headers) / 8 * 8;
    let end = ipv6::HEADER + header.payload_len;
    if room == 0 || packet.checksum == Checksum::Missing || for_routers >= end {
        return Err(Malformed::BadField);
    }
    let next = front[named_at];
    let mut repeated = front[..for_routers].to_vec();
    repeated[named_at] = protocol::FRAGMENT;
    repeated.resize(headers, 0);
    let data = packet.tail(for_routers);
    let length = end - for_routers;
    let mut fragments = Vec::with_capacity(length.div_ceil(room));
    for offset in (0..length).step_by(room) {
        let take = room.min(length - offset);
        let payload_len = headers - ipv6::HEADER + take;
        repeated[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        ipv6::Fragment {
            at: for_routers,
            named_at,
            next,
            offset,
            more: offset + take < length,
            id,
        }
        .emit(&mut repeated[for_routers..]);
        let mut payload = data.split_off_front(offset);
        payload.truncate(take);
        let mut part = if headers + tcp::MAX_HEADER > HEAD {
            // All headers of a packet are in its first piece.
            let mut bytes = repeated.clone();
            bytes.extend_from_slice(&payload.to_vec());
            Packet::from_wire(Bytes::from_vec(bytes))
        } else {
            // The header of the upper layer stays in the front of the first.
            let mut head = [0u8; HEAD];
            head[..headers].copy_from_slice(&repeated);
            let upper = match offset {
                0 => (front.len() - for_routers).min(HEAD - headers).min(take),
                _ => 0,
            };
            head[headers..headers + upper]
                .copy_from_slice(&front[for_routers..for_routers + upper]);
            payload.advance(upper);
            Packet::new(&head[..headers + upper], payload, Checksum::Unchecked)
        };
        part.tx_queue = packet.tx_queue;
        part.nested = packet.nested;
        part.transmit = packet.transmit;
        fragments.push(part);
    }
    Ok(fragments)
}

fn fragment_v4(packet: &Packet, mtu: usize, id: u16) -> Result<Vec<Packet>, Malformed> {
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
        part.nested = packet.nested;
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
/// The most fragments one datagram may arrive in: as many as the longest one
/// takes over a link with an MTU of 552.
const MAX_FRAGMENTS: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    src: IpAddr,
    dst: IpAddr,
    /// Of IPv4 alone: the fragments of an IPv6 packet may name several.
    protocol: u8,
    id: u32,
    /// The interface of one whose IPv6 destination another link may have too,
    /// zero for any other.
    link: u32,
}

/// The headers that a datagram gets back.
enum First {
    V4(ipv4::Header),
    /// Those before the Fragment header, which name what came after it.
    V6(Vec<u8>),
}

impl First {
    fn len(&self) -> usize {
        match self {
            First::V4(_) => ipv4::HEADER,
            First::V6(headers) => headers.len(),
        }
    }

    /// The headers of the datagram with `total` bytes after them, and room
    /// for those.
    fn over(&self, total: usize) -> Vec<u8> {
        let mut bytes = alloc::vec![0u8; self.len() + total];
        match self {
            First::V4(first) => ipv4::Header {
                header_len: ipv4::HEADER,
                total_len: ipv4::HEADER + total,
                more_fragments: false,
                fragment_offset: 0,
                ..*first
            }
            .emit(&mut bytes),
            First::V6(headers) => {
                bytes[..headers.len()].copy_from_slice(headers);
                let length = headers.len() - ipv6::HEADER + total;
                bytes[4..6].copy_from_slice(&(length as u16).to_be_bytes());
            }
        }
        bytes
    }
}

/// What a fragment says of itself.
struct Part {
    key: Key,
    first: First,
    offset: usize,
    more: bool,
    data: Bytes,
}

impl Part {
    fn of(fragment: &Fragment, link: u32) -> Result<Part, Malformed> {
        let packet = &fragment.packet;
        let front = packet.front();
        let (first, at, offset, more, protocol, id);
        if fragment.dst.is_ipv4() {
            let header = ipv4::Header::parse_unchecked(front, packet.len())?;
            (at, offset, more) = (
                header.header_len,
                header.fragment_offset,
                header.more_fragments,
            );
            (protocol, id) = (header.protocol, header.id.into());
            first = First::V4(header);
        } else {
            let header = ipv6::Fragment::find(front)?.ok_or(Malformed::BadField)?;
            let mut headers = front[..header.at].to_vec();
            headers[header.named_at] = header.next;
            (at, offset, more) = (header.at + ipv6::FRAGMENT, header.offset, header.more);
            (protocol, id) = (0, header.id);
            first = First::V6(headers);
        }
        let mut data = packet.tail(at);
        data.truncate(fragment.end - at);
        let data = data.contiguous();
        let length = data.len();
        // IPv4 counts the header in the length of a datagram.
        let whole = match &first {
            First::V4(_) => ipv4::HEADER,
            First::V6(headers) => headers.len() - ipv6::HEADER,
        } + offset
            + length;
        // Every fragment but the last carries a multiple of eight bytes,
        // and none reaches past the largest datagram.
        if length == 0 || (more && !length.is_multiple_of(8)) || whole > ipv4::MAX_DATAGRAM {
            return Err(Malformed::BadField);
        }
        Ok(Part {
            key: Key {
                src: fragment.src,
                dst: fragment.dst,
                protocol,
                id,
                link: if on_each_link(fragment.dst) { link } else { 0 },
            },
            first,
            offset,
            more,
            data,
        })
    }
}

/// Whether an address of IPv6 may mean another machine on each link.
fn on_each_link(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => v6.is_multicast() || v6.is_unicast_link_local(),
    }
}

/// A datagram put back together.
pub struct Whole {
    pub packet: Packet,
    /// The length of the longest packet that brought a part of it.
    pub longest: usize,
}

struct Datagram {
    key: Key,
    /// The first fragment's headers, once it has arrived.
    first: Option<First>,
    longest: usize,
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

    /// Takes one fragment that came by the interface `link`; returns the
    /// whole datagram once its last missing piece arrives.
    pub fn insert(
        &mut self,
        now: Instant,
        fragment: &Fragment,
        link: u32,
    ) -> Result<Option<Whole>, Malformed> {
        self.expire(now);
        let Part {
            key,
            first,
            offset,
            more,
            data,
        } = Part::of(fragment, link)?;
        let end = offset + data.len();
        let index = match self.datagrams.iter().position(|d| d.key == key) {
            Some(index) => index,
            None => {
                if self.datagrams.len() == MAX_DATAGRAMS {
                    self.evict_oldest();
                }
                self.datagrams.push(Datagram {
                    key,
                    first: None,
                    longest: 0,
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
        let is_copy = |(start, piece): &(usize, Bytes)| {
            *start == offset && piece.as_slice() == data.as_slice()
        };
        if (more || datagram.total == Some(end)) && datagram.pieces.iter().any(is_copy) {
            return Ok(None);
        }
        let overlap = datagram
            .pieces
            .iter()
            .find(|(start, piece)| offset < start + piece.len() && *start < end);
        if let Some((start, piece)) = overlap {
            // One entirely contained in another is no overlap to Linux.
            if offset < *start || end > *start + piece.len() {
                self.overlaps += 1;
            }
        }
        let conflict = datagram.pieces.len() == MAX_FRAGMENTS
            || overlap.is_some()
            || match (more, datagram.total) {
                (false, Some(total)) => total != end,
                (false, None) => datagram.pieces.iter().any(|(s, p)| s + p.len() > end),
                (true, Some(total)) => end > total,
                (true, None) => false,
            };
        if conflict {
            self.remove(index);
            return Err(Malformed::BadField);
        }
        if !more {
            datagram.total = Some(end);
        }
        if offset == 0 {
            datagram.first = Some(first);
        }
        datagram.longest = datagram.longest.max(fragment.end);
        let at = datagram
            .pieces
            .partition_point(|(start, _)| *start < offset);
        datagram.held += data.len();
        self.held += data.len();
        datagram.pieces.insert(at, (offset, data));
        let complete = match (&datagram.first, datagram.total) {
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
        let mut bytes = first.over(total);
        for (offset, piece) in &datagram.pieces {
            let at = first.len() + offset;
            bytes[at..at + piece.len()].copy_from_slice(piece.as_slice());
        }
        Ok(Some(Whole {
            packet: Packet::from_wire(Bytes::from_vec(bytes)),
            longest: datagram.longest,
        }))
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
    use core::net::{Ipv4Addr, Ipv6Addr};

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

    #[test]
    fn ids_come_back_late_and_in_no_order() {
        let mut state = 1u32;
        let mut byte = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        };
        let ids = Ids::new((0..Ids::SEED).map(|_| byte()).collect());
        let given: Vec<u16> = (0..=u16::MAX).map(|_| ids.next()).collect();
        let mut sorted = given.clone();
        sorted.sort_unstable();
        assert!(sorted.into_iter().eq(0..=u16::MAX), "an id came twice");
        assert_eq!(ids.next(), given[0]);
        // No step from one id to the next is much more common than others:
        // a random order has each of the 65536 about once.
        let mut steps = vec![0u32; 1 << 16];
        for pair in given.windows(2) {
            steps[usize::from(pair[1].wrapping_sub(pair[0]))] += 1;
        }
        let most = steps.into_iter().max().unwrap();
        assert!(most < 20, "{most} times the same step");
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
            assert!(piece.fragment && piece.dont_fragment == piece.dst.is_ipv6());
            if let Some(whole) = reassembler.insert(Instant(0), &piece, 1).unwrap() {
                assert_eq!(index + 1, count);
                assert!(whole.longest <= next.min(mtu) && whole.longest + 8 > next.min(mtu));
                return whole.packet;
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

    /// The fragments of an IPv6 packet of UDP with `body`.
    fn fragments_v6(body: &[u8], mtu: usize) -> Vec<Fragment> {
        let route = ip::Route {
            src: Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 1).into(),
            dst: Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 2).into(),
            ttl: 9,
            tos: 4,
            dont_fragment: false,
            offload: false,
        };
        let mut payload = Payload::new();
        for piece in body.chunks(body.len().div_ceil(3)) {
            assert!(payload.push(Bytes::copy_from(piece)));
        }
        let length = ((body.len() + 8) as u16).to_be_bytes();
        let header = [0, 1, 0, 2, length[0], length[1], 0, 0];
        let packet = ip::build(&route, ip::UDP, &header, 6, payload);
        let fragments = fragment_for(&packet, mtu);
        let first = ip::parse(fragments[0].clone()).unwrap();
        assert_eq!(first.upper_front()[..4], header[..4]);
        let parse = |piece: Packet| {
            let piece = ip::parse(Packet::from_wire(Bytes::from_vec(piece.to_wire()))).unwrap();
            assert!(piece.fragment && piece.protocol == ip::UDP);
            piece
        };
        fragments.into_iter().map(parse).collect()
    }

    #[test]
    fn fragments_of_ipv6_come_back_together() {
        let body = data(5000);
        let mut pieces = fragments_v6(&body, 1280);
        assert_eq!(pieces.len(), 5);
        let ends = pieces.iter().map(|piece| piece.end).collect::<Vec<_>>();
        assert_eq!(ends, [1280, 1280, 1280, 1280, 48 + 5008 - 4 * 1232]);
        pieces.swap(0, 3);
        let mut reassembler = Reassembler::new();
        let last = pieces.pop().unwrap();
        for piece in &pieces {
            assert!(reassembler.insert(Instant(0), piece, 1).unwrap().is_none());
        }
        let whole = reassembler.insert(Instant(0), &last, 1).unwrap().unwrap();
        assert_eq!(whole.longest, 1280);
        let whole = ip::parse(whole.packet).unwrap();
        assert_eq!((whole.ttl, whole.tos, whole.fragment), (9, 4, false));
        assert_eq!(whole.udp().unwrap().1.to_vec(), body);
        assert_eq!(reassembler.held(), 0);
    }

    /// The headers for routers come back, and that for the receiver counts as
    /// data.
    #[test]
    fn extension_headers_of_ipv6_stay() {
        let mut pieces = fragments_v6(&data(1500), 1280);
        for piece in &mut pieces {
            let mut wire = piece.packet.to_wire();
            let options = [wire[6], 0, 1, 4, 0, 0, 0, 0];
            wire[6] = protocol::HOP_BY_HOP;
            wire.splice(ipv6::HEADER..ipv6::HEADER, options);
            let length = ((wire.len() - ipv6::HEADER) as u16).to_be_bytes();
            wire[4..6].copy_from_slice(&length);
            *piece = ip::parse(Packet::from_wire(Bytes::from_vec(wire))).unwrap();
        }
        let mut reassembler = Reassembler::new();
        assert!(reassembler
            .insert(Instant(0), &pieces[1], 1)
            .unwrap()
            .is_none());
        let whole = reassembler
            .insert(Instant(0), &pieces[0], 1)
            .unwrap()
            .unwrap();
        let whole = ip::parse(whole.packet).unwrap();
        assert_eq!((whole.upper, whole.fragment), (ipv6::HEADER + 8, false));
        assert_eq!(whole.udp().unwrap().1.to_vec(), data(1500));
    }

    /// Every fragment has the headers for routers, however long, and they are
    /// once in what comes back.
    #[test]
    fn headers_for_routers_repeat() {
        let fixed = fragments_v6(&data(1500), 1280)[0].packet.to_wire();
        let udp = [&[0, 1, 0, 2, 0x0b, 0xc0, 0, 0][..], &data(3000)].concat();
        for units in [1u8, 2, 9, 32] {
            let mut wire = fixed[..ipv6::HEADER].to_vec();
            wire[6] = protocol::HOP_BY_HOP;
            let mut options = vec![0u8; usize::from(units) * 8];
            options[..2].copy_from_slice(&[protocol::ROUTING, units - 1]);
            wire.extend_from_slice(&options);
            wire.extend_from_slice(&[protocol::DEST_OPTIONS, 0, 4, 0, 0, 0, 0, 0]);
            let for_routers = wire.len();
            wire.extend_from_slice(&[protocol::UDP, 0, 1, 4, 0, 0, 0, 0]);
            wire.extend_from_slice(&udp);
            let length = ((wire.len() - ipv6::HEADER) as u16).to_be_bytes();
            wire[4..6].copy_from_slice(&length);
            let packet = Packet::from_wire(Bytes::from_vec(wire.clone()));
            let mut reassembler = Reassembler::new();
            let mut whole = None;
            for piece in fragment_for(&packet, 1280) {
                assert_eq!(piece.front()[6..for_routers - 8], wire[6..for_routers - 8]);
                assert_eq!(piece.front()[for_routers - 8], protocol::FRAGMENT);
                let piece = ip::parse(piece).unwrap();
                assert!(whole.is_none() && piece.fragment);
                whole = reassembler.insert(Instant(0), &piece, 1).unwrap();
            }
            assert_eq!(whole.unwrap().packet.to_wire(), wire);
            // No room for eight bytes of data.
            let least = for_routers + ipv6::FRAGMENT + 8;
            assert!(super::fragment(&packet, least - 1, 1).is_err());
            assert!(super::fragment(&packet, least, 1).is_ok());
        }
    }

    /// The address of a group, and one of a link, may be on two links.
    #[test]
    fn links_are_apart() {
        let own = Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 2);
        let near = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        let group = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        for (dst, joins) in [(own, true), (near, false), (group, false)] {
            let mut pieces = fragments_v6(&data(1500), 1280);
            for piece in &mut pieces {
                piece.dst = dst.into();
            }
            let mut reassembler = Reassembler::new();
            let mut insert = |at: usize, link| {
                let whole = reassembler.insert(Instant(0), &pieces[at], link);
                whole.unwrap().is_some()
            };
            assert!(!insert(0, 1));
            assert_eq!(insert(1, 2), joins);
            assert_eq!(insert(1, 1), !joins);
        }
    }

    /// The ids of the two families, and of two senders, are apart.
    #[test]
    fn bad_fragments_of_ipv6_are_refused() {
        let pieces = fragments_v6(&data(3000), 1280);
        let mut reassembler = Reassembler::new();
        let change = |piece: &Fragment, change: &dyn Fn(&mut Vec<u8>)| {
            let mut wire = piece.packet.to_wire();
            change(&mut wire);
            ip::parse(Packet::from_wire(Bytes::from_vec(wire))).unwrap()
        };
        // Not a multiple of eight before the last fragment.
        let odd = change(&pieces[0], &|wire| {
            wire.truncate(1277);
            wire[4..6].copy_from_slice(&1237u16.to_be_bytes());
        });
        assert!(reassembler.insert(Instant(0), &odd, 1).is_err());
        // Past the largest datagram.
        let far = change(&pieces[2], &|wire| {
            wire[42..44].copy_from_slice(&0xfff8u16.to_be_bytes())
        });
        assert!(reassembler.insert(Instant(0), &far, 1).is_err());
        // Another sender's does not complete it.
        assert!(reassembler
            .insert(Instant(0), &pieces[0], 1)
            .unwrap()
            .is_none());
        assert!(reassembler
            .insert(Instant(0), &pieces[1], 1)
            .unwrap()
            .is_none());
        let foreign = change(&pieces[2], &|wire| wire[23] = 9);
        assert!(reassembler
            .insert(Instant(0), &foreign, 1)
            .unwrap()
            .is_none());
        assert_eq!(reassembler.in_progress(), 2);
        // An overlap ends it.
        let over = change(&pieces[1], &|wire| {
            let offset = u16::from_be_bytes([wire[42], wire[43]]) - 8;
            wire[42..44].copy_from_slice(&offset.to_be_bytes());
        });
        assert!(reassembler.insert(Instant(0), &over, 1).is_err());
        assert_eq!(reassembler.in_progress(), 1);
        assert!(reassembler
            .insert(Instant(0), &pieces[2], 1)
            .unwrap()
            .is_none());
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
                let out = reassembler.insert(Instant(0), &piece, 1).unwrap();
                assert_eq!(out.is_some(), step == 2);
                result = out;
            }
            let datagram = ip::parse(result.unwrap().packet).unwrap();
            assert!(!datagram.fragment);
            assert_eq!(datagram.end, ipv4::HEADER + 3000);
            assert_eq!(datagram.upper_payload().to_vec(), whole);
            assert_eq!(reassembler.held(), 0);
            assert_eq!(reassembler.in_progress(), 0);
        }
    }

    #[test]
    fn the_longest_datagram_comes_over_links_with_a_small_mtu() {
        const LONGEST: usize = 65_535 - ipv4::HEADER;
        let whole = data(LONGEST);
        for mtu in [576, 552] {
            let length = (mtu - ipv4::HEADER) / 8 * 8;
            let mut reassembler = Reassembler::new();
            let mut last = None;
            for (index, part) in whole.chunks(length).enumerate() {
                assert!(last.is_none());
                let offset = index * length;
                let piece = fragment(9, offset, part, offset + part.len() < LONGEST);
                last = reassembler.insert(Instant(0), &piece, 1).unwrap();
            }
            let datagram = ip::parse(last.unwrap().packet).unwrap();
            assert_eq!(datagram.upper_payload().to_vec(), whole);
        }
    }

    #[test]
    fn overlaps_drop_the_datagram() {
        let whole = data(2000);
        let mut reassembler = Reassembler::new();
        let piece = fragment(1, 0, &whole[..1000], true);
        assert!(reassembler.insert(Instant(0), &piece, 1).unwrap().is_none());
        let piece = fragment(1, 992, &whole[992..2000], false);
        assert!(reassembler.insert(Instant(0), &piece, 1).is_err());
        assert_eq!(reassembler.overlaps, 1);
        assert_eq!(reassembler.in_progress(), 0);
        assert_eq!(reassembler.held(), 0);
    }

    #[test]
    fn a_copy_of_a_fragment_changes_nothing() {
        let whole = data(2000);
        let first = fragment(4, 0, &whole[..1000], true);
        let last = fragment(4, 1000, &whole[1000..], false);
        for order in [[&first, &first, &last], [&last, &last, &first]] {
            let mut reassembler = Reassembler::new();
            let mut insert = |piece| reassembler.insert(Instant(0), piece, 1).unwrap();
            assert!(insert(order[0]).is_none() && insert(order[1]).is_none());
            let datagram = ip::parse(insert(order[2]).unwrap().packet).unwrap();
            assert_eq!(datagram.upper_payload().to_vec(), whole);
            assert_eq!((reassembler.held(), reassembler.in_progress()), (0, 0));
        }
        // Other bytes in the same place are of another datagram.
        let mut reassembler = Reassembler::new();
        let other = fragment(4, 0, &whole[8..1008], true);
        assert!(reassembler.insert(Instant(0), &first, 1).is_ok());
        assert!(reassembler.insert(Instant(0), &other, 1).is_err());
        assert_eq!(reassembler.in_progress(), 0);
    }

    #[test]
    fn bad_lengths_are_refused() {
        let mut reassembler = Reassembler::new();
        // Not a multiple of eight before the last fragment.
        let piece = fragment(2, 0, &data(100), true);
        assert!(reassembler.insert(Instant(0), &piece, 1).is_err());
        // Past the largest datagram.
        let piece = fragment(2, 65528, &data(16), false);
        assert!(reassembler.insert(Instant(0), &piece, 1).is_err());
        // Two different ends.
        let piece = fragment(3, 800, &data(200), false);
        assert!(reassembler.insert(Instant(0), &piece, 1).unwrap().is_none());
        let piece = fragment(3, 1600, &data(200), false);
        assert!(reassembler.insert(Instant(0), &piece, 1).is_err());
        assert_eq!(reassembler.in_progress(), 0);
    }

    #[test]
    fn bounded_by_count_bytes_and_time() {
        let mut reassembler = Reassembler::new();
        let filler = data(1480);
        for id in 0..1000u16 {
            let piece = fragment(id, 0, &filler, true);
            reassembler.insert(Instant(0), &piece, 1).unwrap();
            assert!(reassembler.in_progress() <= MAX_DATAGRAMS);
        }
        // Many fragments of one datagram stop at the byte and count caps.
        let mut reassembler = Reassembler::new();
        let mut refused = false;
        for index in 0..4000usize {
            let piece = fragment(77, index * 1480, &filler, true);
            match reassembler.insert(Instant(0), &piece, 1) {
                Ok(_) => assert!(reassembler.held() <= MAX_BYTES),
                Err(_) => refused = true,
            }
            if index * 1480 + 1480 + 20 > 65535 {
                break;
            }
        }
        assert!(refused);
        let piece = fragment(5, 0, &filler, true);
        reassembler.insert(Instant(0), &piece, 1).unwrap();
        let pending = reassembler.in_progress();
        reassembler.expire(Instant(0) + TIMEOUT);
        assert_eq!(reassembler.timeouts, pending as u64);
        assert_eq!(reassembler.in_progress(), 0);
        assert_eq!(reassembler.held(), 0);
    }
}
