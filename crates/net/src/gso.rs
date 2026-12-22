//! Segmentation and checksum offload done in software, and the partial
//! checksum a device finishes.
//!
//! [`segment`] splits a super-segment, a TCP packet carrying several MSS of
//! payload or a UDP packet carrying the data of several datagrams, into the
//! packets a device with segmentation offload would send. They share the
//! super-segment's payload buffers; only their headers are written.
//!
//! [`partial_checksum`] leaves a TCP or UDP checksum for the device, as
//! virtio's `VIRTIO_NET_HDR_F_NEEDS_CSUM` expects: the field holds the
//! folded pseudo-header sum, and the device adds the bytes from
//! `csum_start` to the end and stores the complement at `csum_start +
//! csum_offset`.
//!
//! [`finish_checksum`] computes one that nothing on the way out will.
//!
//! All of them work on the packet inside for one that a tunnel sends whole,
//! [`Packet::inner`], and keep the headers around it right: the lengths, the
//! ids, the checksum of an IPv4 header, and that of a UDP header if there is
//! one, as its field says by not being zero.

use alloc::{vec, vec::Vec};
use core::net::IpAddr;

use crate::{
    bytes::{Checksum, Packet, HEAD, PIECES},
    checksum::{self, Sum},
    wire::{be32, ipv4, ipv6, protocol, tcp, udp, Malformed, Result},
};

/// Where the device finishes a partial checksum, and where the payload
/// starts: virtio-net's `csum_start`, `csum_offset` and `hdr_len`, past
/// the link header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offload {
    pub csum_start: usize,
    pub csum_offset: usize,
    pub header_len: usize,
}

/// The most datagrams that one UDP packet carries.
pub const MOST_DATAGRAMS: usize = 128;

/// Whether a super-segment is one of UDP and not of TCP.
#[inline]
pub fn is_udp(packet: &Packet) -> bool {
    let front = packet.front().get(packet.inner()..).unwrap_or_default();
    let at = match front.first() {
        Some(first) if first >> 4 == 4 => 9,
        _ => 6,
    };
    front.get(at) == Some(&protocol::UDP)
}

/// The header of IP in front of the packet inside, and that of UDP if it is
/// in one.
struct Outer {
    src: IpAddr,
    dst: IpAddr,
    header_len: usize,
    /// The id, and whether each piece has another: nobody cuts those that
    /// may not be.
    v4: Option<(u16, bool)>,
    udp: Option<usize>,
}

impl Outer {
    /// `None` if nothing is around the packet.
    fn parse(packet: &Packet) -> Result<Option<Outer>> {
        let inner = packet.inner();
        if inner == 0 {
            return Ok(None);
        }
        let (front, length) = (packet.front(), packet.len());
        let (src, dst, protocol, header_len, v4) = match front.first().map(|byte| byte >> 4) {
            Some(4) => {
                let header = ipv4::Header::parse_unchecked(front, length)?;
                let v4 = (header.id, !header.dont_fragment);
                let (src, dst) = (header.src.into(), header.dst.into());
                (src, dst, header.protocol, header.header_len, Some(v4))
            }
            Some(6) => {
                let header = ipv6::Header::parse(front, length)?;
                let (src, dst) = (header.src.into(), header.dst.into());
                (src, dst, header.protocol, header.upper_offset, None)
            }
            _ => return Err(Malformed::BadField),
        };
        let udp = (protocol == protocol::UDP).then_some(header_len);
        if header_len + udp.map_or(0, |_| udp::HEADER) > inner {
            return Err(Malformed::BadField);
        }
        Ok(Some(Outer {
            src,
            dst,
            header_len,
            v4,
            udp,
        }))
    }

    /// Computes the checksum of the UDP header, if it is to have one. That of
    /// `inside` is right by now or gets right on the way, so what the bytes
    /// from there on add up to is known.
    fn finish(&self, packet: &mut Packet, inside: &Headers) {
        let Some(at) = self.udp else {
            return;
        };
        let length = packet.len() - at;
        let rest = !inside.pseudo_sum(packet.len() - inside.upper);
        let front = packet.front_mut(inside.end);
        let field = at + 6..at + 8;
        if front[field.clone()] == [0, 0] {
            return;
        }
        front[field.clone()].fill(0);
        let mut sum = Sum::new();
        sum.add_pseudo(self.src, self.dst, protocol::UDP, length);
        sum.add(&front[at..inside.upper]);
        sum.add(&rest.to_be_bytes());
        // Zero says that there is none.
        let value = match sum.finish() {
            0 => u16::MAX,
            value => value,
        };
        front[field].copy_from_slice(&value.to_be_bytes());
    }
}

/// Makes the packet that `front` starts with, whose IP header takes
/// `header_len` bytes, one of `length` bytes, with the id `id` for IPv4.
fn resize(front: &mut [u8], header_len: usize, length: usize, id: Option<u16>) {
    let Some(id) = id else {
        let payload_len = (length - ipv6::HEADER) as u16;
        front[4..6].copy_from_slice(&payload_len.to_be_bytes());
        return;
    };
    front[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    front[4..6].copy_from_slice(&id.to_be_bytes());
    front[10..12].fill(0);
    let sum = checksum::of(&front[..header_len]);
    front[10..12].copy_from_slice(&sum.to_be_bytes());
}

/// The headers of a whole TCP or UDP packet, or of the one inside. Places
/// are from the start of all.
pub(crate) struct Headers {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    /// Where the transport header starts.
    pub upper: usize,
    /// Where the payload starts.
    pub end: usize,
    v4: Option<ipv4::Header>,
}

impl Headers {
    pub fn parse(packet: &Packet) -> Result<Headers> {
        let start = packet.inner();
        let head = packet.front().get(start..).ok_or(Malformed::Truncated)?;
        let length = packet.len() - start;
        let (src, dst, protocol, upper, v4) = match head.first().map(|byte| byte >> 4) {
            Some(4) => {
                let header = ipv4::Header::parse_unchecked(head, length)?;
                if header.total_len != length || header.is_fragment() {
                    return Err(Malformed::BadField);
                }
                let (src, dst) = (header.src.into(), header.dst.into());
                (src, dst, header.protocol, header.header_len, Some(header))
            }
            Some(6) => {
                let header = ipv6::Header::parse(head, length)?;
                if ipv6::HEADER + header.payload_len != length || header.fragmented {
                    return Err(Malformed::BadField);
                }
                let (src, dst) = (header.src.into(), header.dst.into());
                (src, dst, header.protocol, header.upper_offset, None)
            }
            Some(_) => return Err(Malformed::BadField),
            None => return Err(Malformed::Truncated),
        };
        let transport = match protocol {
            protocol::TCP => {
                let byte = head.get(upper + 12).ok_or(Malformed::Truncated)?;
                let length = usize::from(byte >> 4) * 4;
                if length < tcp::HEADER {
                    return Err(Malformed::BadField);
                }
                length
            }
            protocol::UDP => udp::HEADER,
            _ => return Err(Malformed::BadField),
        };
        if upper + transport > head.len() {
            return Err(Malformed::Truncated);
        }
        Ok(Headers {
            src,
            dst,
            protocol,
            upper: start + upper,
            end: start + upper + transport,
            v4,
        })
    }

    /// Where the checksum field is from the transport header.
    pub fn checksum_offset(&self) -> usize {
        if self.protocol == protocol::TCP {
            16
        } else {
            6
        }
    }

    /// The folded pseudo-header sum a partial checksum field holds.
    fn pseudo_sum(&self, transport_len: usize) -> u16 {
        let mut sum = Sum::new();
        sum.add_pseudo(self.src, self.dst, self.protocol, transport_len);
        !sum.finish()
    }
}

/// Leaves `packet`'s TCP or UDP checksum for the device to finish.
pub fn partial_checksum(packet: &mut Packet) -> Result<Offload> {
    let headers = Headers::parse(packet)?;
    if let Some(outer) = Outer::parse(packet)? {
        outer.finish(packet, &headers);
    }
    let at = headers.upper + headers.checksum_offset();
    let value = headers.pseudo_sum(packet.len() - headers.upper);
    packet.front_mut(headers.end)[at..at + 2].copy_from_slice(&value.to_be_bytes());
    Ok(Offload {
        csum_start: headers.upper,
        csum_offset: headers.checksum_offset(),
        header_len: headers.end,
    })
}

/// Computes `packet`'s TCP or UDP checksum when it is missing.
pub fn finish_checksum(packet: &mut Packet) -> Result<()> {
    if packet.checksum != Checksum::Missing {
        return Ok(());
    }
    let headers = Headers::parse(packet)?;
    if let Some(outer) = Outer::parse(packet)? {
        outer.finish(packet, &headers);
    }
    let at = headers.upper + headers.checksum_offset();
    let length = packet.len() - headers.upper;
    let front = packet.front_mut(headers.end);
    front[at..at + 2].fill(0);
    let mut sum = Sum::new();
    sum.add_pseudo(headers.src, headers.dst, headers.protocol, length);
    sum.add(&front[headers.upper..]);
    // A front that is no head holds the first piece of the payload.
    if packet.head().is_empty() {
        for piece in packet.payload.pieces().iter().skip(1) {
            sum.add(piece.as_slice());
        }
    } else {
        sum.add_payload(&packet.payload);
    }
    let mut value = sum.finish();
    if value == 0 && headers.protocol == protocol::UDP {
        value = 0xffff;
    }
    packet.front_mut(headers.end)[at..at + 2].copy_from_slice(&value.to_be_bytes());
    packet.set_finished();
    Ok(())
}

/// How many packets [`segment`] makes of one.
pub fn count(packet: &Packet, mss: usize) -> Result<usize> {
    let headers = Headers::parse(packet)?;
    if mss == 0 || headers.end > HEAD {
        return Err(Malformed::BadField);
    }
    Ok((packet.len() - headers.end).div_ceil(mss).max(1))
}

/// Splits a packet into segments of at most `mss` payload bytes, their
/// checksums missing. TCP's sequence numbers advance; FIN and PSH stay on
/// the last segment, CWR on the first; each UDP segment is a datagram of its
/// own, and each IPv4 segment takes the next id and its own header checksum.
/// Around the packet inside of a tunnel's, each gets headers of its own too.
/// The segments keep the packet's header layout, so the [`Offload`] of the
/// packet holds for each.
pub fn segment(packet: &Packet, mss: usize) -> Result<Vec<Packet>> {
    cut(packet, mss, 1)
}

/// Splits a super-segment of many pieces into shorter ones of at most
/// [`PIECES`], for a card that cuts segments and takes no more pieces.
pub fn shorten(packet: &Packet, mss: usize) -> Result<Vec<Packet>> {
    let mut parts = cut(packet, mss, PIECES)?;
    if parts
        .iter()
        .any(|part| part.payload.pieces().len() > PIECES)
    {
        parts = cut(packet, mss, 1)?;
    }
    for part in &mut parts {
        part.payload.gather();
    }
    Ok(parts)
}

/// Whether `packet` can go into a tunnel that puts `around` bytes in front
/// before its checksum is computed and it is cut. If so, its headers are where
/// both find them later.
pub fn can_enclose(packet: &mut Packet, around: usize) -> bool {
    // There is one packet inside, so no other tunnel is around it.
    if packet.checksum != Checksum::Missing || packet.inner() != 0 {
        return false;
    }
    let Ok(headers) = Headers::parse(packet) else {
        return false;
    };
    let fits = headers.end + around <= HEAD;
    if fits {
        packet.front_mut(headers.end);
    }
    fits
}

/// The packets that `packet` would be on a wire, with nothing left to do;
/// none if it is broken.
pub fn on_wire(packet: &Packet) -> Vec<Packet> {
    let mut packets = match packet.gso {
        Some(mss) => segment(packet, usize::from(mss)).unwrap_or_default(),
        None => vec![packet.clone()],
    };
    let all = packets.iter_mut().all(|one| finish_checksum(one).is_ok());
    if all {
        packets
    } else {
        Vec::new()
    }
}

/// Splits a super-segment into as few as have at most `longest` bytes, for a
/// tunnel whose headers would make it longer than a packet can be.
pub fn split(packet: &Packet, longest: usize) -> Result<Vec<Packet>> {
    let mss = usize::from(packet.gso.ok_or(Malformed::BadField)?);
    let end = Headers::parse(packet)?.end;
    let each = longest.saturating_sub(end).checked_div(mss).unwrap_or(0);
    cut(packet, mss, each)
}

/// [`segment`] into packets of up to `each` segments.
fn cut(packet: &Packet, mss: usize, each: usize) -> Result<Vec<Packet>> {
    let size = mss * each;
    let headers = Headers::parse(packet)?;
    let outer = Outer::parse(packet)?;
    if size == 0 || headers.end > HEAD {
        return Err(Malformed::BadField);
    }
    let tcp = headers.protocol == protocol::TCP;
    let data = packet.tail(headers.end);
    let template = &packet.front()[..headers.end];
    let (inner, upper) = (packet.inner(), headers.upper);
    let seq = if tcp { be32(template, upper + 4) } else { 0 };
    let count = data.len().div_ceil(size).max(1);
    let mut segments = Vec::with_capacity(count);
    for index in 0..count {
        let offset = index * size;
        let length = size.min(data.len() - offset);
        let mut head = [0u8; HEAD];
        let head = &mut head[..headers.end];
        head.copy_from_slice(template);
        let transport_len = headers.end - upper + length;
        if tcp {
            let seq = seq.wrapping_add(offset as u32);
            head[upper + 4..upper + 8].copy_from_slice(&seq.to_be_bytes());
            if index + 1 < count {
                head[upper + 13] &= !(tcp::Flags::FIN.0 | tcp::Flags::PSH.0);
            }
            if index > 0 {
                // CWR.
                head[upper + 13] &= !0x80;
            }
        } else {
            head[upper + 4..upper + 6].copy_from_slice(&(transport_len as u16).to_be_bytes());
        }
        // Of the segments that it stands for, each has an id of its own.
        let passed = (index * each) as u16;
        let whole = headers.end + length;
        let id = headers.v4.map(|v4| match packet.same_id {
            true => v4.id,
            false => v4.id.wrapping_add(passed),
        });
        resize(&mut head[inner..], upper - inner, whole - inner, id);
        if let Some(outer) = &outer {
            let id = outer.v4.map(|(id, counts)| match counts {
                true => id.wrapping_add(passed),
                false => id,
            });
            resize(head, outer.header_len, whole, id);
            if let Some(at) = outer.udp {
                head[at + 4..at + 6].copy_from_slice(&((whole - at) as u16).to_be_bytes());
            }
        }
        let payload = data.part(offset..offset + length);
        let mut segment = Packet::new(head, payload, Checksum::Missing);
        segment.gso = (length > mss).then_some(mss as u16);
        segment.set_piece_of(packet);
        segments.push(segment);
    }
    Ok(segments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bytes::{Bytes, Payload},
        ip::{self, Route},
        tcp::{self as stack, Segment},
        wire::tcp::Flags,
    };
    use core::net::{Ipv4Addr, Ipv6Addr};

    const CWR: u8 = 0x80;

    fn routes() -> [Route; 2] {
        let v4 = Route {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)),
            dst: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)),
            ttl: 64,
            tos: 0,
            dont_fragment: true,
            offload: true,
        };
        let v6 = Route {
            src: IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0x15)),
            dst: IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 2)),
            ..v4
        };
        [v4, v6]
    }

    /// A super-segment of `data` in three slices, with timestamps.
    fn super_segment(route: &Route, data: &[u8]) -> Packet {
        let header = tcp::Header {
            src_port: 40000,
            dst_port: 80,
            seq: 0xffff_f000,
            ack: 7,
            flags: Flags(Flags::ACK.0 | Flags::PSH.0 | Flags::FIN.0 | CWR),
            window: 512,
            options: tcp::Options {
                timestamp: Some((1, 2)),
                ..tcp::Options::default()
            },
            ..tcp::Header::default()
        };
        let mut payload = Payload::new();
        let bytes = Bytes::copy_from(data);
        let (a, b) = (data.len().min(1000), data.len().min(1001));
        payload.push(bytes.slice(0..a));
        payload.push(bytes.slice(a..b));
        payload.push(bytes.slice(b..data.len()));
        stack::build(route, &header, payload)
    }

    /// What a device does with a partial checksum.
    fn device_checksum(wire: &mut [u8], offload: Offload) {
        let mut sum = Sum::new();
        sum.add(&wire[offload.csum_start..]);
        let at = offload.csum_start + offload.csum_offset;
        wire[at..at + 2].copy_from_slice(&sum.finish().to_be_bytes());
    }

    fn finished(mut packet: Packet) -> Packet {
        finish_checksum(&mut packet).unwrap();
        packet
    }

    fn receive(wire: Vec<u8>) -> Segment {
        let datagram = ip::parse(Packet::from_wire(Bytes::from_vec(wire))).unwrap();
        Segment::parse(&datagram).expect("a valid segment")
    }

    #[test]
    fn segments_carry_the_super_segment_in_order() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i * 7 + i / 251) as u8).collect();
        for route in routes() {
            let packet = super_segment(&route, &data);
            let mss = 1448;
            // As built, and as one buffer a program wrote to a TUN device.
            let mut written = Packet::from_wire(Bytes::from_vec(packet.to_wire()));
            written.checksum = Checksum::Missing;
            let wires = |packet: &Packet| {
                let segments = segment(packet, mss).unwrap().into_iter();
                segments.map(finished).collect::<Vec<_>>()
            };
            let segments = wires(&packet);
            assert!(segments
                .iter()
                .map(Packet::to_wire)
                .eq(wires(&written).iter().map(Packet::to_wire)));
            assert_eq!(segments.len(), 4);
            let mut received = Vec::new();
            let mut ids = Vec::new();
            for (index, segment) in segments.iter().enumerate() {
                let wire = segment.to_wire();
                if route.dst.is_ipv4() {
                    ids.push(u16::from_be_bytes([wire[4], wire[5]]));
                }
                let parsed = receive(wire);
                assert_eq!(
                    parsed.header.seq,
                    0xffff_f000u32.wrapping_add((index * mss) as u32)
                );
                assert_eq!(parsed.header.ack, 7);
                assert_eq!(parsed.header.options.timestamp, Some((1, 2)));
                let last = index == 3;
                assert_eq!(parsed.has(Flags::FIN), last);
                assert_eq!(parsed.has(Flags::PSH), last);
                assert!(parsed.has(Flags::ACK));
                assert_eq!(
                    segment.head()[segment.head().len() - 32 + 13] & CWR != 0,
                    index == 0
                );
                assert_eq!(parsed.payload.len(), if last { 656 } else { mss });
                received.extend(parsed.payload.to_vec());
            }
            assert_eq!(received, data);
            if route.dst.is_ipv4() {
                assert_eq!(ids, vec![0, 1, 2, 3]);
            }
        }
    }

    #[test]
    fn segments_share_the_payload_buffers() {
        let data = vec![9u8; 5000];
        let packet = super_segment(&routes()[0], &data);
        let base = packet.payload.pieces()[2].as_slice().as_ptr();
        let segments = segment(&packet, 1448).unwrap();
        // The second segment starts 1448 bytes in: 447 into the third
        // slice.
        let second = segments[1].payload.pieces()[0].as_slice().as_ptr();
        assert_eq!(second, base.wrapping_add(447));
    }

    #[test]
    fn partial_checksums_finish_on_the_device() {
        let data: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        for route in routes() {
            let mut packet = super_segment(&route, &data);
            let offload = partial_checksum(&mut packet).unwrap();
            let ip_len = if route.dst.is_ipv4() { 20 } else { 40 };
            assert_eq!(offload.csum_start, ip_len);
            assert_eq!(offload.csum_offset, 16);
            assert_eq!(offload.header_len, ip_len + 32);
            let mut received = Vec::new();
            for mut segment in segment(&packet, 1000).unwrap() {
                assert_eq!(partial_checksum(&mut segment), Ok(offload));
                let mut wire = segment.to_wire();
                // Unfinished, the checksum is wrong.
                let datagram = ip::parse(Packet::from_wire(Bytes::from_vec(wire.clone()))).unwrap();
                assert_eq!(datagram.tcp().err(), Some(Malformed::Checksum));
                device_checksum(&mut wire, offload);
                received.extend(receive(wire).payload.to_vec());
            }
            assert_eq!(received, data);
        }
    }

    #[test]
    fn udp_partial_checksum() {
        let route = routes()[0];
        let mut header = [0u8; udp::HEADER];
        udp::Header {
            src_port: 68,
            dst_port: 67,
            length: udp::HEADER + 300,
            checksum: 0,
        }
        .emit(&mut header);
        let data = Payload::from_bytes(Bytes::from_vec(vec![5; 300]));
        let mut packet = ip::build(&route, ip::UDP, &header, 6, data);
        let offload = partial_checksum(&mut packet).unwrap();
        assert_eq!((offload.csum_start, offload.csum_offset), (20, 6));
        let mut wire = packet.to_wire();
        device_checksum(&mut wire, offload);
        let datagram = ip::parse(Packet::from_wire(Bytes::from_vec(wire))).unwrap();
        assert_eq!(datagram.udp().unwrap().1.len(), 300);
    }

    #[test]
    fn segments_are_counted_without_cutting() {
        for route in routes() {
            for len in [0, 1, 1448, 1449, 5000] {
                let packet = super_segment(&route, &vec![5; len]);
                for mss in [1, 700, 1448, 60_000] {
                    let segments = segment(&packet, mss).unwrap();
                    assert_eq!(count(&packet, mss), Ok(segments.len()));
                }
                assert_eq!(count(&packet, 0), Err(Malformed::BadField));
            }
        }
    }

    #[test]
    fn small_and_unsuitable_packets() {
        let route = routes()[0];
        let packet = super_segment(&route, &[1; 100]);
        let one = segment(&packet, 1448).unwrap();
        assert_eq!(one.len(), 1);
        assert!(receive(finished(one[0].clone()).to_wire()).has(Flags::FIN));
        assert_eq!(segment(&packet, 0).err(), Some(Malformed::BadField));
        // Neither TCP nor UDP.
        let echo = ip::build(&route, ip::ICMP, &[0; 8], 2, Payload::new());
        assert_eq!(segment(&echo, 1448).err(), Some(Malformed::BadField));
    }

    #[test]
    fn datagrams_of_one_packet() {
        let data: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        for route in routes() {
            let mut header = [0u8; udp::HEADER];
            udp::Header {
                src_port: 1000,
                dst_port: 2000,
                length: udp::HEADER + data.len(),
                checksum: 0,
            }
            .emit(&mut header);
            let payload = Payload::from_bytes(Bytes::copy_from(&data));
            let mut packet = ip::build(&route, ip::UDP, &header, 6, payload);
            packet.gso = Some(1200);
            assert!(is_udp(&packet));
            assert!(!is_udp(&super_segment(&route, &data)));
            let headers = if route.dst.is_ipv4() { 28 } else { 48 };
            assert_eq!(ip::packet_size(&packet), headers + 1200);
            let mut received = Vec::new();
            for (segment, length) in segment(&packet, 1200)
                .unwrap()
                .into_iter()
                .zip([1200, 1200, 600])
            {
                assert_eq!(segment.len(), headers + length);
                let wire = finished(segment).to_wire();
                let datagram = ip::parse(Packet::from_wire(Bytes::from_vec(wire))).unwrap();
                let (header, payload) = datagram.udp().unwrap();
                assert_eq!((header.src_port, header.dst_port), (1000, 2000));
                received.extend(payload.to_vec());
            }
            assert_eq!(received, data);
        }
    }

    /// What a tunnel puts in front of a packet.
    #[derive(Clone, Copy, Debug)]
    struct Around {
        over_v6: bool,
        /// The encapsulation limit, in a header of options.
        limited: bool,
        /// Whether the checksum of UDP is there, if UDP is.
        udp: Option<bool>,
        gre: usize,
        frame: bool,
        dont_fragment: bool,
    }

    impl Around {
        /// The headers, for `length` bytes inside. The id is `index`, unless
        /// nobody may cut the packet.
        fn headers(&self, length: usize, index: u16) -> Vec<u8> {
            let mut inside = Vec::new();
            if self.udp.is_some() {
                let rest = self.gre + if self.frame { 14 } else { 0 };
                let mut header = [0; udp::HEADER];
                udp::Header {
                    src_port: 50000,
                    dst_port: 5555,
                    length: udp::HEADER + rest + length,
                    checksum: 0,
                }
                .emit(&mut header);
                inside.extend(header);
            }
            inside.extend((0..self.gre).map(|i| 0x20 + i as u8));
            if self.frame {
                inside.extend((0..14).map(|i| 0xa0 + i));
            }
            let behind = match self {
                Self { udp: Some(_), .. } => protocol::UDP,
                Self { gre: 0, .. } => protocol::IPIP,
                _ => protocol::GRE,
            };
            let [v4, v6] = routes();
            let mut header = vec![
                0;
                if self.over_v6 {
                    ipv6::HEADER
                } else {
                    ipv4::HEADER
                }
            ];
            if self.over_v6 {
                let options = match self.limited {
                    true => crate::tunnel::emit_limit(behind, 4).to_vec(),
                    false => Vec::new(),
                };
                let IpAddr::V6(src) = v6.src else { panic!() };
                let IpAddr::V6(dst) = v6.dst else { panic!() };
                ipv6::Header {
                    traffic_class: 3,
                    flow_label: 77,
                    payload_len: options.len() + inside.len() + length,
                    hop_limit: 9,
                    src,
                    dst,
                    protocol: match self.limited {
                        true => protocol::DEST_OPTIONS,
                        false => behind,
                    },
                    upper_offset: ipv6::HEADER,
                    fragmented: false,
                }
                .emit(&mut header);
                header.extend(options);
            } else {
                let IpAddr::V4(src) = v4.src else { panic!() };
                let IpAddr::V4(dst) = v4.dst else { panic!() };
                ipv4::Header {
                    tos: 3,
                    header_len: ipv4::HEADER,
                    total_len: ipv4::HEADER + inside.len() + length,
                    id: match self.dont_fragment {
                        true => 0,
                        false => 0xfffeu16.wrapping_add(index),
                    },
                    dont_fragment: self.dont_fragment,
                    more_fragments: false,
                    fragment_offset: 0,
                    ttl: 9,
                    protocol: behind,
                    src,
                    dst,
                }
                .emit(&mut header);
            }
            header.extend(inside);
            header
        }

        /// The packet as it is with nothing left to do, all of it summed.
        fn wire(&self, inside: &Packet, index: u16) -> Vec<u8> {
            let mut wire = self.headers(inside.len(), index);
            wire.extend(inside.to_wire());
            if self.udp == Some(true) {
                let at = match (self.over_v6, self.limited) {
                    (false, _) => ipv4::HEADER,
                    (true, false) => ipv6::HEADER,
                    (true, true) => ipv6::HEADER + 8,
                };
                let route = routes()[usize::from(self.over_v6)];
                let mut sum = Sum::new();
                sum.add_pseudo(route.src, route.dst, protocol::UDP, wire.len() - at);
                sum.add(&wire[at..]);
                let value = match sum.finish() {
                    0 => 0xffff,
                    value => value,
                };
                wire[at + 6..at + 8].copy_from_slice(&value.to_be_bytes());
            }
            wire
        }

        /// The same packet with the checksums left to do, as a tunnel makes
        /// it.
        fn enclose(&self, packet: &mut Packet) {
            let mut headers = self.headers(packet.len(), 0);
            let udp = headers.len() - self.gre - if self.frame { 14 } else { 0 };
            if self.udp == Some(true) {
                headers[udp - 1] = 1;
            }
            // In two steps, like one that adds a header of GRE first.
            packet.enclose(&headers[udp..]);
            packet.enclose(&headers[..udp]);
        }

        fn all() -> Vec<Around> {
            let mut all = Vec::new();
            for index in 0..96usize {
                let bit = |bit: usize| index >> bit & 1 != 0;
                let around = Around {
                    over_v6: bit(0),
                    limited: bit(0) && bit(1),
                    dont_fragment: bit(1),
                    gre: if bit(2) { 8 } else { 0 },
                    frame: bit(2) && bit(3),
                    udp: [None, Some(false), Some(true)][index / 32],
                };
                all.push(around);
            }
            all
        }
    }

    /// Super-segments of TCP and UDP over IPv4 and IPv6 with `data`.
    fn super_segments(data: &[u8], mss: u16) -> Vec<Packet> {
        let mut all = Vec::new();
        for route in routes() {
            let mut header = [0u8; udp::HEADER];
            udp::Header {
                src_port: 1000,
                dst_port: 2000,
                length: udp::HEADER + data.len(),
                checksum: 0,
            }
            .emit(&mut header);
            let payload = Payload::from_bytes(Bytes::copy_from(data));
            all.push(super_segment(&route, data));
            all.push(ip::build(&route, ip::UDP, &header, 6, payload));
        }
        for packet in &mut all {
            packet.gso = Some(mss);
        }
        all
    }

    /// Where the packet inside does not fit with its headers, a tunnel cuts
    /// first.
    fn fits(headers: usize, packet: &Packet) -> bool {
        headers + Headers::parse(packet).unwrap().end <= HEAD
    }

    #[test]
    fn a_packet_in_a_tunnel_is_cut_like_its_pieces_before() {
        let data: Vec<u8> = (0..5001u32).map(|i| (i * 7 + i / 251) as u8).collect();
        let mut compared = 0;
        for packet in super_segments(&data, 1301) {
            for around in Around::all() {
                let length = around.headers(0, 0).len();
                if !fits(length, &packet) {
                    continue;
                }
                let mut whole = packet.clone();
                around.enclose(&mut whole);
                assert_eq!(whole.inner(), length);
                assert_eq!(is_udp(&whole), is_udp(&packet));
                assert_eq!(
                    ip::packet_size(&whole),
                    length + ip::packet_size(&packet),
                    "{around:?}"
                );
                let pieces = segment(&whole, 1301).unwrap();
                let before = segment(&packet, 1301).unwrap();
                assert_eq!((pieces.len(), before.len()), (4, 4));
                for (index, (piece, before)) in pieces.into_iter().zip(before).enumerate() {
                    let expected = around.wire(&finished(before), index as u16);
                    let mut left = piece.clone();
                    let offload = partial_checksum(&mut left).unwrap();
                    let mut left = left.to_wire();
                    device_checksum(&mut left, offload);
                    assert_eq!(left, expected, "{around:?}");
                    let piece = finished(piece);
                    assert_eq!((piece.inner(), piece.checksum), (0, Checksum::Valid));
                    assert_eq!(piece.to_wire(), expected, "{around:?}");
                    compared += 1;
                }
            }
        }
        assert!(compared > 1000, "{compared}");
    }

    #[test]
    fn a_packet_comes_out_of_a_tunnel_as_it_went_in() {
        let data = vec![3; 5000];
        for packet in super_segments(&data, 1300) {
            for around in Around::all() {
                let mut whole = packet.clone();
                around.enclose(&mut whole);
                let length = whole.inner();
                // Something on the way puts a header in front and takes it
                // off.
                whole.prepend(&[0; 4]);
                whole.advance(4);
                assert_eq!(whole.inner(), length);
                whole.advance(length);
                assert_eq!(whole.inner(), 0);
                assert_eq!(whole.checksum, Checksum::Missing);
                assert_eq!(whole.to_wire(), packet.to_wire());
            }
        }
    }

    #[test]
    fn only_a_packet_with_something_left_to_do_has_one_inside() {
        let mut packet = finished(super_segment(&routes()[0], &[1; 100]));
        packet.enclose(&[0x45; 20]);
        assert_eq!(packet.inner(), 0);
    }

    #[test]
    fn what_a_tunnel_takes_out_has_as_much_left_to_do() {
        let data = vec![3; 5000];
        for packet in super_segments(&data, 1300) {
            for around in Around::all() {
                let mut whole = packet.clone();
                let headers = around.headers(0, 0).len();
                let room = can_enclose(&mut whole, headers);
                assert_eq!(room, fits(headers, &packet));
                if !room {
                    continue;
                }
                around.enclose(&mut whole);
                assert!(!can_enclose(&mut whole.clone(), 0));
                assert_eq!(on_wire(&whole).len(), 4);
                // In two steps, for one that is in UDP.
                let first = headers.min(28);
                let mut out = whole.take_out(first..whole.len());
                assert_eq!(out.inner(), headers - first);
                out.enclose(&[9; 20]);
                assert_eq!(out.inner(), headers - first + 20);
                let out = out.take_out(headers - first + 20..out.len());
                assert_eq!((out.inner(), out.gso), (0, Some(1300)));
                assert_eq!(out.checksum, Checksum::Missing);
                assert_eq!(out.to_wire(), packet.to_wire());
            }
        }
        // One that has nothing left to do is only bytes.
        let packet = on_wire(&super_segments(&data, 1300)[0]).remove(0);
        let out = packet.take_out(20..100);
        assert_eq!((out.len(), out.gso), (80, None));
        assert_eq!(out.checksum, Checksum::Unchecked);
        assert_eq!(out.to_wire(), packet.to_wire()[20..100]);
    }

    #[test]
    fn a_long_packet_becomes_two() {
        let data: Vec<u8> = (0..65000u32).map(|i| (i * 7 + i / 251) as u8).collect();
        for packet in super_segments(&data, 1400) {
            let parts = split(&packet, 65000).unwrap();
            assert_eq!(parts.len(), 2);
            assert!(parts.iter().all(|part| part.len() <= 65000));
            assert!(parts[0].len() > 63000);
            let cut = |packet: &Packet| segment(packet, 1400).unwrap();
            let pieces = parts.iter().flat_map(cut);
            assert!(pieces
                .map(|piece| finished(piece).to_wire())
                .eq(cut(&packet)
                    .into_iter()
                    .map(|piece| finished(piece).to_wire())));
        }
        // What is left has no more than one piece.
        let packet = &super_segments(&data[..2801], 1400)[1];
        let parts = split(packet, 2900).unwrap();
        assert_eq!((parts[0].gso, parts[1].gso), (Some(1400), None));
        // Not one piece fits.
        assert_eq!(split(packet, 1000).err(), Some(Malformed::BadField));
    }
}
