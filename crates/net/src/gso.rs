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

use alloc::vec::Vec;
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
    let front = packet.front();
    let at = match front.first() {
        Some(first) if first >> 4 == 4 => 9,
        _ => 6,
    };
    front.get(at) == Some(&protocol::UDP)
}

/// The headers of a whole TCP or UDP packet.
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
        let head = packet.front();
        let length = packet.len();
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
            upper,
            end: upper + transport,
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
    packet.checksum = Checksum::Valid;
    Ok(())
}

/// Splits a packet into segments of at most `mss` payload bytes, their
/// checksums missing. TCP's sequence numbers advance; FIN and PSH stay on
/// the last segment, CWR on the first; each UDP segment is a datagram of its
/// own, and each IPv4 segment takes the next id and its own header checksum.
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

/// [`segment`] into packets of up to `each` segments.
fn cut(packet: &Packet, mss: usize, each: usize) -> Result<Vec<Packet>> {
    let size = mss * each;
    let headers = Headers::parse(packet)?;
    if mss == 0 || headers.end > HEAD {
        return Err(Malformed::BadField);
    }
    let tcp = headers.protocol == protocol::TCP;
    let data = packet.tail(headers.end);
    let template = &packet.front()[..headers.end];
    let upper = headers.upper;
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
        match headers.v4 {
            Some(v4) => {
                let id = match packet.same_id {
                    true => v4.id,
                    false => v4.id.wrapping_add((index * each) as u16),
                };
                head[2..4].copy_from_slice(&((upper + transport_len) as u16).to_be_bytes());
                head[4..6].copy_from_slice(&id.to_be_bytes());
                head[10..12].fill(0);
                let sum = checksum::of(&head[..upper]);
                head[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            None => {
                let payload_len = upper - ipv6::HEADER + transport_len;
                head[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            }
        }
        let payload = data.part(offset..offset + length);
        let mut segment = Packet::new(head, payload, Checksum::Missing);
        segment.gso = (length > mss).then_some(mss as u16);
        segment.same_id = packet.same_id;
        segment.tx_queue = packet.tx_queue;
        segment.nested = packet.nested;
        segment.transmit = packet.transmit;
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
    use alloc::vec;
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
}
