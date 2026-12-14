//! Segmentation and checksum offload done in software, and the partial
//! checksum a device finishes.
//!
//! [`segment`] splits a TCP super-segment, a packet carrying several
//! MSS of payload, into the segments a device with TCP segmentation
//! offload would send. The segments share the super-segment's payload
//! buffers; only their headers are written.
//!
//! [`partial_checksum`] leaves a TCP or UDP checksum for the device, as
//! virtio's `VIRTIO_NET_HDR_F_NEEDS_CSUM` expects: the field holds the
//! folded pseudo-header sum, and the device adds the bytes from
//! `csum_start` to the end and stores the complement at `csum_start +
//! csum_offset`.
//!
//! Both work on packets the stack built, with every header in the head.

use alloc::vec::Vec;
use core::net::IpAddr;

use crate::{
    bytes::{Packet, HEAD},
    checksum::{self, Sum},
    wire::{be32, ipv4, ipv6, protocol, tcp, udp, Malformed, Result},
};

/// How segments carry their transport checksum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checksum {
    /// Computed.
    Full,
    /// Left for the device, as [`partial_checksum`] leaves it.
    Partial,
}

/// Where the device finishes a partial checksum, and where the payload
/// starts: virtio-net's `csum_start`, `csum_offset` and `hdr_len`, past
/// the link header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offload {
    pub csum_start: usize,
    pub csum_offset: usize,
    pub header_len: usize,
}

/// The headers of a packet the stack built.
struct Headers {
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    /// Where the transport header starts.
    upper: usize,
    /// Where the payload starts.
    end: usize,
    v4: Option<ipv4::Header>,
}

fn headers(packet: &Packet) -> Result<Headers> {
    let head = packet.head();
    let length = packet.len();
    let (src, dst, protocol, upper, v4) = match head.first().map(|byte| byte >> 4) {
        Some(4) => {
            let header = ipv4::Header::parse(head, length, true)?;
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

fn csum_offset(protocol: u8) -> usize {
    if protocol == protocol::TCP {
        16
    } else {
        6
    }
}

/// The folded pseudo-header sum a partial checksum field holds.
fn pseudo_sum(headers: &Headers, transport_len: usize) -> u16 {
    let mut sum = Sum::new();
    sum.add_pseudo(headers.src, headers.dst, headers.protocol, transport_len);
    !sum.finish()
}

/// Leaves `packet`'s TCP or UDP checksum for the device to finish.
pub fn partial_checksum(packet: &mut Packet) -> Result<Offload> {
    let headers = headers(packet)?;
    let at = headers.upper + csum_offset(headers.protocol);
    let value = pseudo_sum(&headers, packet.len() - headers.upper);
    packet.head_mut()[at..at + 2].copy_from_slice(&value.to_be_bytes());
    Ok(Offload {
        csum_start: headers.upper,
        csum_offset: csum_offset(headers.protocol),
        header_len: headers.end,
    })
}

/// Splits a TCP packet into segments of at most `mss` payload bytes.
/// Sequence numbers advance; FIN and PSH stay on the last segment, CWR on
/// the first; each IPv4 segment takes the next id and its own header
/// checksum. The segments keep the packet's header layout, so the
/// [`Offload`] of the packet holds for each.
pub fn segment(packet: &Packet, mss: usize, checksum: Checksum) -> Result<Vec<Packet>> {
    let headers = headers(packet)?;
    if headers.protocol != protocol::TCP || mss == 0 {
        return Err(Malformed::BadField);
    }
    let data = packet.tail(headers.end).ok_or(Malformed::BadField)?;
    let template = &packet.head()[..headers.end];
    let upper = headers.upper;
    let seq = be32(template, upper + 4);
    let count = data.len().div_ceil(mss).max(1);
    let mut segments = Vec::with_capacity(count);
    for index in 0..count {
        let offset = index * mss;
        let length = mss.min(data.len() - offset);
        let mut head = [0u8; HEAD];
        let head = &mut head[..headers.end];
        head.copy_from_slice(template);
        head[upper + 4..upper + 8].copy_from_slice(&seq.wrapping_add(offset as u32).to_be_bytes());
        if index + 1 < count {
            head[upper + 13] &= !(tcp::Flags::FIN.0 | tcp::Flags::PSH.0);
        }
        if index > 0 {
            // CWR.
            head[upper + 13] &= !0x80;
        }
        let transport_len = headers.end - upper + length;
        match headers.v4 {
            Some(v4) => {
                let id = v4.id.wrapping_add(index as u16);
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
        let mut payload = data.split_off_front(offset);
        payload.truncate(length);
        let value = match checksum {
            Checksum::Partial => pseudo_sum(&headers, transport_len),
            Checksum::Full => {
                head[upper + 16..upper + 18].fill(0);
                let mut sum = Sum::new();
                sum.add_pseudo(headers.src, headers.dst, protocol::TCP, transport_len);
                sum.add(&head[upper..]);
                sum.add_payload(&payload);
                sum.finish()
            }
        };
        head[upper + 16..upper + 18].copy_from_slice(&value.to_be_bytes());
        segments.push(Packet::new(head, payload, packet.trusted));
    }
    Ok(segments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bytes::{Bytes, Payload},
        ip::{self, Parsed, Route},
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
            trusted: false,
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
    fn finish_checksum(wire: &mut [u8], offload: Offload) {
        let mut sum = Sum::new();
        sum.add(&wire[offload.csum_start..]);
        let at = offload.csum_start + offload.csum_offset;
        wire[at..at + 2].copy_from_slice(&sum.finish().to_be_bytes());
    }

    fn receive(wire: Vec<u8>) -> Segment {
        let Ok(Parsed::Datagram(datagram)) = ip::parse(Packet::from_wire(Bytes::from_vec(wire)))
        else {
            panic!("not a datagram");
        };
        Segment::parse(&datagram).expect("a valid segment")
    }

    #[test]
    fn segments_carry_the_super_segment_in_order() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i * 7 + i / 251) as u8).collect();
        for route in routes() {
            let packet = super_segment(&route, &data);
            let mss = 1448;
            let segments = segment(&packet, mss, Checksum::Full).unwrap();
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
        let segments = segment(&packet, 1448, Checksum::Full).unwrap();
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
            for segment in segment(&packet, 1000, Checksum::Partial).unwrap() {
                let mut wire = segment.to_wire();
                // Unfinished, the checksum is wrong.
                let Ok(Parsed::Datagram(datagram)) =
                    ip::parse(Packet::from_wire(Bytes::from_vec(wire.clone())))
                else {
                    panic!("not a datagram");
                };
                assert_eq!(datagram.tcp().err(), Some(Malformed::Checksum));
                finish_checksum(&mut wire, offload);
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
        finish_checksum(&mut wire, offload);
        let Ok(Parsed::Datagram(datagram)) = ip::parse(Packet::from_wire(Bytes::from_vec(wire)))
        else {
            panic!("not a datagram");
        };
        assert_eq!(datagram.udp().unwrap().1.len(), 300);
    }

    #[test]
    fn small_and_unsuitable_packets() {
        let route = routes()[0];
        let packet = super_segment(&route, &[1; 100]);
        let one = segment(&packet, 1448, Checksum::Full).unwrap();
        assert_eq!(one.len(), 1);
        assert!(receive(one[0].to_wire()).has(Flags::FIN));
        assert_eq!(
            segment(&packet, 0, Checksum::Full).err(),
            Some(Malformed::BadField)
        );
        // Headers not in the head.
        let wire = Packet::from_wire(Bytes::from_vec(packet.to_wire()));
        assert!(segment(&wire, 1448, Checksum::Full).is_err());
        // Not TCP.
        let udp = ip::build(&route, ip::UDP, &[0; 8], 6, Payload::new());
        assert_eq!(
            segment(&udp, 1448, Checksum::Full).err(),
            Some(Malformed::BadField)
        );
    }
}
