//! The network layer: a packet parsed into a datagram of an upper-layer
//! protocol, and datagrams built into packets.

use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::Range,
};

use crate::{
    bytes::{Packet, Payload, View, HEAD},
    checksum::Sum,
    wire::{icmp, ipv4, ipv6, protocol, tcp, udp, Malformed, Result},
};

/// A datagram for an upper-layer protocol.
#[derive(Clone)]
pub struct Datagram {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub ttl: u8,
    pub tos: u8,
    /// Where the upper-layer header starts in the packet.
    pub upper: usize,
    /// Where the datagram ends: link padding past it is not its own.
    pub end: usize,
    pub packet: Packet,
}

/// A parsed packet: a datagram, or an IPv4 fragment for reassembly.
pub enum Parsed {
    Datagram(Datagram),
    Fragment(ipv4::Header, Packet),
}

/// Parses the IP header of `packet`.
pub fn parse(packet: Packet) -> Result<Parsed> {
    let front = packet.front();
    let version = front.first().ok_or(Malformed::Truncated)? >> 4;
    let available = packet.len();
    match version {
        4 => {
            let header = ipv4::Header::parse(front, available, packet.trusted)?;
            if header.is_fragment() {
                return Ok(Parsed::Fragment(header, packet));
            }
            Ok(Parsed::Datagram(Datagram {
                src: IpAddr::V4(header.src),
                dst: IpAddr::V4(header.dst),
                protocol: header.protocol,
                ttl: header.ttl,
                tos: header.tos,
                upper: header.header_len,
                end: header.total_len,
                packet,
            }))
        }
        6 => {
            let header = ipv6::Header::parse(front, available)?;
            if header.fragmented {
                // IPv6 reassembly is not done; a whole packet in a
                // Fragment header passes.
                return Err(Malformed::BadField);
            }
            Ok(Parsed::Datagram(Datagram {
                src: IpAddr::V6(header.src),
                dst: IpAddr::V6(header.dst),
                protocol: header.protocol,
                ttl: header.hop_limit,
                tos: header.traffic_class,
                upper: header.upper_offset,
                end: ipv6::HEADER + header.payload_len,
                packet,
            }))
        }
        _ => Err(Malformed::BadField),
    }
}

impl Datagram {
    /// The upper-layer bytes in the packet's front, header first.
    pub fn upper_front(&self) -> &[u8] {
        let front = self.packet.front();
        &front[self.upper.min(front.len())..self.end.min(front.len())]
    }

    pub fn upper_len(&self) -> usize {
        self.end - self.upper
    }

    /// The bytes of the packet in `range`, where they are.
    pub fn view(&self, range: Range<usize>) -> View<'_> {
        View::new(&[], &self.packet).slice(range)
    }

    /// The datagram's bytes from `offset` past the upper-layer start.
    fn data_from(&self, offset: usize) -> Result<Payload> {
        let mut data = self
            .packet
            .tail(self.upper + offset)
            .ok_or(Malformed::BadField)?;
        data.truncate(self.end - self.upper - offset);
        Ok(data)
    }

    /// The whole upper-layer datagram, header included.
    pub fn upper_payload(&self) -> Payload {
        if self.packet.head().is_empty() {
            self.data_from(0).unwrap_or_default()
        } else {
            let mut payload = Payload::from_bytes(crate::Bytes::copy_from(self.upper_front()));
            for piece in self.packet.payload.pieces() {
                payload.push(piece.clone());
            }
            payload.truncate(self.upper_len());
            payload
        }
    }

    /// Checks the upper-layer checksum, with the pseudo-header when
    /// `pseudo`; trusted packets pass.
    fn check(&self, pseudo: bool) -> Result<()> {
        if self.packet.trusted {
            return Ok(());
        }
        let mut sum = Sum::new();
        if pseudo {
            sum.add_pseudo(self.src, self.dst, self.protocol, self.upper_len());
        }
        let front = self.upper_front();
        sum.add(front);
        // A packet from the wire has every byte in its front; one with a
        // head has the rest in its payload.
        if !self.packet.head().is_empty() {
            let mut rest = self.packet.payload.clone();
            rest.truncate(self.end.saturating_sub(self.packet.head().len()));
            sum.add_payload(&rest);
        }
        if sum.finish() == 0 {
            Ok(())
        } else {
            Err(Malformed::Checksum)
        }
    }

    pub fn tcp(&self) -> Result<(tcp::Header, Payload)> {
        let header = tcp::Header::parse(self.upper_front(), self.upper_len())?;
        self.check(true)?;
        Ok((header, self.data_from(header.header_len)?))
    }

    pub fn udp(&self) -> Result<(udp::Header, Payload)> {
        let header = udp::Header::parse(self.upper_front(), self.upper_len())?;
        // A zero checksum over IPv4 means none was computed.
        if header.checksum != 0 || self.dst.is_ipv6() {
            self.check(true)?;
        }
        let mut data = self.data_from(udp::HEADER)?;
        data.truncate(header.length - udp::HEADER);
        Ok((header, data))
    }

    pub fn icmp(&self) -> Result<(icmp::Header, Payload)> {
        let header = icmp::Header::parse(self.upper_front())?;
        self.check(self.dst.is_ipv6())?;
        Ok((header, self.data_from(icmp::HEADER)?))
    }
}

/// What a datagram to send needs besides its bytes.
#[derive(Clone, Copy, Debug)]
pub struct Route {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub ttl: u8,
    pub tos: u8,
    /// The checksums can be left out: the packet stays on this machine.
    pub trusted: bool,
}

/// Builds a packet of `protocol` with `upper` as the upper-layer header
/// and `payload` after it. The upper-layer checksum, at `checksum_at` in
/// `upper`, is filled in unless the route is trusted; ICMPv4 sums no
/// pseudo-header.
pub fn build(
    route: &Route,
    protocol: u8,
    upper: &[u8],
    checksum_at: usize,
    payload: Payload,
) -> Packet {
    let ip_len = match route.dst {
        IpAddr::V4(_) => ipv4::HEADER,
        IpAddr::V6(_) => ipv6::HEADER,
    };
    let mut head = [0u8; HEAD];
    let upper_len = upper.len() + payload.len();
    head[ip_len..ip_len + upper.len()].copy_from_slice(upper);
    if !route.trusted {
        let mut sum = Sum::new();
        if protocol != crate::wire::protocol::ICMP {
            sum.add_pseudo(route.src, route.dst, protocol, upper_len);
        }
        sum.add(upper);
        sum.add_payload(&payload);
        let mut value = sum.finish();
        if value == 0 && protocol == crate::wire::protocol::UDP {
            value = 0xffff;
        }
        head[ip_len + checksum_at..ip_len + checksum_at + 2].copy_from_slice(&value.to_be_bytes());
    }
    match (route.src, route.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => ipv4::Header {
            tos: route.tos,
            header_len: ipv4::HEADER,
            total_len: ipv4::HEADER + upper_len,
            id: 0,
            more_fragments: false,
            fragment_offset: 0,
            ttl: route.ttl,
            protocol,
            src,
            dst,
        }
        .emit(&mut head, route.trusted),
        (src, dst) => ipv6::Header {
            traffic_class: route.tos,
            flow_label: 0,
            payload_len: upper_len,
            hop_limit: route.ttl,
            src: v6(src),
            dst: v6(dst),
            protocol,
            upper_offset: ipv6::HEADER,
            fragmented: false,
        }
        .emit(&mut head),
    }
    Packet::new(&head[..ip_len + upper.len()], payload, route.trusted)
}

fn v6(address: IpAddr) -> Ipv6Addr {
    match address {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

/// The address an IPv4-mapped IPv6 address stands for, or the address.
pub fn unmap(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => address,
        },
        v4 => v4,
    }
}

/// The address as an IPv6 socket reports it: IPv4 ones mapped.
pub fn map(address: IpAddr) -> Ipv6Addr {
    v6(address)
}

/// Whether `address` is a loopback address, 127.0.0.0/8 or ::1.
pub fn is_loopback(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

pub const LOCALHOST_V4: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The largest payload an upper layer may put in one datagram to `dst`
/// over a link of `mtu` bytes.
pub fn max_payload(dst: IpAddr, mtu: usize) -> usize {
    match dst {
        IpAddr::V4(_) => mtu.min(ipv4::MAX_DATAGRAM) - ipv4::HEADER,
        IpAddr::V6(_) => mtu.min(ipv6::HEADER + 65535) - ipv6::HEADER,
    }
}

pub use protocol::{ICMP, ICMPV6, TCP, UDP};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Bytes;

    fn route(trusted: bool) -> Route {
        Route {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            ttl: 64,
            tos: 0,
            trusted,
        }
    }

    fn udp_packet(route: &Route, data: &[u8]) -> Packet {
        let mut header = [0u8; udp::HEADER];
        udp::Header {
            src_port: 1000,
            dst_port: 2000,
            length: udp::HEADER + data.len(),
            checksum: 0,
        }
        .emit(&mut header);
        build(
            route,
            UDP,
            &header,
            6,
            Payload::from_bytes(Bytes::copy_from(data)),
        )
    }

    fn datagram(packet: Packet) -> Datagram {
        match parse(packet).unwrap() {
            Parsed::Datagram(datagram) => datagram,
            Parsed::Fragment(..) => panic!("a fragment"),
        }
    }

    #[test]
    fn udp_through_the_wire_with_checksums() {
        for route in [
            route(false),
            Route {
                src: IpAddr::V6(Ipv6Addr::LOCALHOST),
                dst: IpAddr::V6(Ipv6Addr::LOCALHOST),
                ..route(false)
            },
        ] {
            let packet = udp_packet(&route, b"hello, world");
            let mut wire = packet.to_wire();
            // Link padding past the datagram is ignored.
            wire.extend_from_slice(&[0xee; 6]);
            let parsed = datagram(Packet::from_wire(Bytes::from_vec(wire.clone())));
            let (header, data) = parsed.udp().unwrap();
            assert_eq!(header.dst_port, 2000);
            assert_eq!(data.to_vec(), b"hello, world");

            let last = wire.len() - 7;
            wire[last] ^= 1;
            let parsed = datagram(Packet::from_wire(Bytes::from_vec(wire)));
            assert_eq!(parsed.udp().err(), Some(Malformed::Checksum));

            // The packet as built, head and payload apart, checks too.
            let (_, data) = datagram(packet).udp().unwrap();
            assert_eq!(data.to_vec(), b"hello, world");
        }
    }

    #[test]
    fn a_trusted_packet_skips_checksums() {
        let packet = udp_packet(&route(true), b"data");
        let wire = packet.to_wire();
        assert_eq!(&wire[26..28], &[0, 0]);
        let (_, data) = datagram(packet).udp().unwrap();
        assert_eq!(data.to_vec(), b"data");
    }

    #[test]
    fn short_udp_length_is_rejected() {
        let mut wire = udp_packet(&route(false), b"data").to_wire();
        wire[24..26].copy_from_slice(&40u16.to_be_bytes());
        let parsed = datagram(Packet::from_wire(Bytes::from_vec(wire)));
        assert_eq!(parsed.udp().err(), Some(Malformed::Truncated));
    }
}
