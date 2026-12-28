//! The network layer: a packet parsed into a datagram of an upper-layer
//! protocol, and datagrams built into packets.

use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::Range,
};

use crate::{
    bytes::{Bytes, Checksum, Packet, Payload, View, HEAD},
    checksum::Sum,
    gso,
    route::Flow,
    wire::{be16, icmp, ipv4, ipv6, protocol, tcp, udp, Malformed, Result},
};

/// A datagram for an upper-layer protocol, or a fragment of one.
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
    /// The packet holds only a part of the datagram, and its upper-layer
    /// header only when that part is the first.
    pub fragment: bool,
    /// The length of the longest packet that brought a part of it, zero for a
    /// datagram that came whole.
    pub longest: usize,
    /// Whether a router has to drop the packet and tell its sender when it
    /// is too big for a link. IPv6 routers always do.
    pub dont_fragment: bool,
    pub packet: Packet,
}

/// Parses the IP header of `packet`.
pub fn parse(packet: Packet) -> Result<Datagram> {
    parse_with(packet, ipv4::Header::parse)
}

/// [`parse`] for a packet that a program of this machine changed: whether it
/// made its header checksum right is for the next one on the way to see.
pub fn parse_unsummed(packet: Packet) -> Result<Datagram> {
    parse_with(packet, ipv4::Header::parse_unchecked)
}

fn parse_with(
    packet: Packet,
    parse_v4: fn(&[u8], usize) -> Result<ipv4::Header>,
) -> Result<Datagram> {
    let front = packet.front();
    let version = front.first().ok_or(Malformed::Truncated)? >> 4;
    let available = packet.len();
    match version {
        4 => {
            let header = parse_v4(front, available)?;
            Ok(Datagram {
                src: IpAddr::V4(header.src),
                dst: IpAddr::V4(header.dst),
                protocol: header.protocol,
                ttl: header.ttl,
                tos: header.tos,
                upper: header.header_len,
                end: header.total_len,
                fragment: header.is_fragment(),
                longest: 0,
                dont_fragment: header.dont_fragment,
                packet,
            })
        }
        6 => {
            let header = ipv6::Header::parse(front, available)?;
            Ok(Datagram {
                src: IpAddr::V6(header.src),
                dst: IpAddr::V6(header.dst),
                protocol: header.protocol,
                ttl: header.hop_limit,
                tos: header.traffic_class,
                upper: header.upper_offset,
                end: ipv6::HEADER + header.payload_len,
                fragment: header.fragmented,
                longest: 0,
                dont_fragment: true,
                packet,
            })
        }
        _ => Err(Malformed::BadField),
    }
}

/// Reads a datagram of which `bytes` are the front, as an error quotes it:
/// its header checksum is as the routers on the way left it. `None` if its
/// headers are not all there.
pub fn quoted(bytes: &[u8]) -> Option<Datagram> {
    let packet = || Packet::from_wire(Bytes::from_vec(bytes.to_vec()));
    let mut datagram = match bytes.first()? >> 4 {
        4 => {
            let header = ipv4::Header::parse_unchecked(bytes, usize::MAX).ok()?;
            Datagram {
                src: IpAddr::V4(header.src),
                dst: IpAddr::V4(header.dst),
                protocol: header.protocol,
                ttl: header.ttl,
                tos: header.tos,
                upper: header.header_len,
                end: header.total_len,
                fragment: header.is_fragment(),
                longest: 0,
                dont_fragment: header.dont_fragment,
                packet: packet(),
            }
        }
        6 => {
            let header = ipv6::Header::parse(bytes, usize::MAX).ok()?;
            Datagram {
                src: IpAddr::V6(header.src),
                dst: IpAddr::V6(header.dst),
                protocol: header.protocol,
                ttl: header.hop_limit,
                tos: header.traffic_class,
                upper: header.upper_offset,
                end: ipv6::HEADER + header.payload_len,
                fragment: header.fragmented,
                longest: 0,
                dont_fragment: true,
                packet: packet(),
            }
        }
        _ => return None,
    };
    datagram.end = datagram.end.min(bytes.len());
    (datagram.upper <= datagram.end).then_some(datagram)
}

/// The part of the type of service that chooses a route: the rest marks
/// congestion.
const DSCP: u8 = 0xfc;

/// What the route of `packet`, which this machine built, depends on.
pub fn flow(packet: &Packet) -> Option<Flow> {
    let front = packet.front();
    let mut flow;
    let upper = if front.first()? >> 4 == 4 {
        let header = ipv4::Header::parse_unchecked(front, packet.len()).ok()?;
        flow = Flow::to(header.dst.into());
        flow.src = Some(header.src.into());
        flow.tos = header.tos & DSCP;
        flow.protocol = header.protocol;
        (!header.is_fragment()).then_some(header.header_len)
    } else {
        let header = ipv6::Header::parse(front, packet.len()).ok()?;
        flow = Flow::to(header.dst.into());
        flow.src = Some(header.src.into());
        flow.tos = header.traffic_class & DSCP;
        flow.protocol = header.protocol;
        (!header.fragmented).then_some(header.upper_offset)
    };
    if let Some(upper) = upper {
        flow.read_ports(&front[upper.min(front.len())..]);
    }
    Some(flow)
}

impl Datagram {
    /// What its route depends on, as it came by interface `iif`.
    pub fn flow(&self, iif: u32) -> Flow {
        let mut flow = Flow {
            src: Some(self.src),
            iif,
            tos: self.tos & DSCP,
            protocol: self.protocol,
            ..Flow::to(self.dst)
        };
        if !self.fragment {
            flow.read_ports(self.upper_front());
        }
        flow
    }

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
    fn data_from(&self, offset: usize) -> Payload {
        let mut data = self.packet.tail(self.upper + offset);
        data.truncate(self.end - self.upper - offset);
        data
    }

    /// The whole upper-layer datagram, header included.
    pub fn upper_payload(&self) -> Payload {
        self.data_from(0)
    }

    /// Checks the upper-layer checksum, with the pseudo-header when
    /// `pseudo`, unless something vouches for the packet.
    fn check(&self, pseudo: bool) -> Result<()> {
        if self.packet.checksum != Checksum::Unchecked {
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

    /// Checks the checksum of TCP, UDP, ICMP or ICMPv6 in a whole datagram,
    /// and notes that it is right, so that nobody has to do so again.
    pub fn verify(&mut self) -> bool {
        let (field, pseudo) = match self.protocol {
            protocol::TCP => (16, true),
            protocol::UDP => (6, true),
            protocol::ICMP => (2, false),
            protocol::ICMPV6 => (2, true),
            _ => return true,
        };
        let Some(sum) = self.upper_front().get(field..field + 2) else {
            return false;
        };
        let none = self.protocol == protocol::UDP && self.dst.is_ipv4() && *sum == [0, 0];
        if !none && self.check(pseudo).is_err() {
            return false;
        }
        if self.packet.checksum == Checksum::Unchecked {
            self.packet.checksum = Checksum::Valid;
        }
        true
    }

    pub fn tcp(&self) -> Result<(tcp::Header, Payload)> {
        let header = tcp::Header::parse(self.upper_front(), self.upper_len())?;
        self.check(true)?;
        Ok((header, self.data_from(header.header_len)))
    }

    pub fn udp(&self) -> Result<(udp::Header, Payload)> {
        let header = udp::Header::parse(self.upper_front(), self.upper_len())?;
        // A zero checksum over IPv4 means none was computed.
        if header.checksum != 0 || self.dst.is_ipv6() {
            self.check(true)?;
        }
        let mut data = self.data_from(udp::HEADER);
        data.truncate(header.length - udp::HEADER);
        Ok((header, data))
    }

    /// The same for a datagram of IPv6 without a checksum, which only the end
    /// of a tunnel may take: RFC 6935.
    pub fn udp_unsummed(&self) -> Result<(udp::Header, Payload)> {
        let header = udp::Header::parse(self.upper_front(), self.upper_len())?;
        if header.checksum != 0 {
            return Err(Malformed::Checksum);
        }
        let mut data = self.data_from(udp::HEADER);
        data.truncate(header.length - udp::HEADER);
        Ok((header, data))
    }

    pub fn icmp(&self) -> Result<(icmp::Header, Payload)> {
        let header = icmp::Header::parse(self.upper_front())?;
        self.check(self.dst.is_ipv6())?;
        Ok((header, self.data_from(icmp::HEADER)))
    }
}

/// What a datagram to send needs besides its bytes.
#[derive(Clone, Copy, Debug)]
pub struct Route {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub ttl: u8,
    pub tos: u8,
    /// Whether no router may cut an IPv4 packet.
    pub dont_fragment: bool,
    /// Whether the checksum of a TCP or UDP header is left out, as
    /// [`Checksum::Missing`].
    pub offload: bool,
}

/// Builds a packet of `protocol` with `upper` as the upper-layer header
/// and `payload` after it. The upper-layer checksum, at `checksum_at` in
/// `upper`, is filled in unless the route leaves it out; ICMPv4 sums no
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
    if !route.offload {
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
            dont_fragment: route.dont_fragment,
            more_fragments: false,
            fragment_offset: 0,
            ttl: route.ttl,
            protocol,
            src,
            dst,
        }
        .emit(&mut head),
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
    let checksum = if route.offload {
        Checksum::Missing
    } else {
        Checksum::Unchecked
    };
    Packet::new(&head[..ip_len + upper.len()], payload, checksum)
}

/// The length of `packet` on the wire: of a super-segment, that of each of
/// its segments.
#[inline]
pub fn packet_size(packet: &Packet) -> usize {
    let Some(mss) = packet.gso else {
        return packet.len();
    };
    let inner = packet.inner();
    let front = packet.front().get(inner..).unwrap_or_default();
    let upper = match front.first() {
        Some(first) if first >> 4 == 4 => usize::from(first & 0xf) * 4,
        _ => ipv6::HEADER,
    };
    let transport = match gso::is_udp(packet) {
        true => udp::HEADER,
        false => front
            .get(upper + 12)
            .map_or(0, |byte| usize::from(byte >> 4) * 4),
    };
    (inner + upper + transport + usize::from(mss)).min(packet.len())
}

/// Whether a router, or this machine, may cut `packet`: an IPv4 one that
/// does not forbid it.
pub fn may_fragment(packet: &Packet) -> bool {
    let front = packet.front();
    let header = ipv4::Header::parse_unchecked(front, packet.len());
    header.is_ok_and(|header| !header.dont_fragment)
}

/// Takes one from the time to live, or hop limit, of a packet that parsed
/// and that a router passes on.
pub fn decrement_ttl(datagram: &mut Datagram) {
    // The upper-layer header stays in the front, where everything looks
    // for it.
    let transport = match datagram.protocol {
        _ if datagram.fragment => 0,
        TCP => datagram
            .upper_front()
            .get(12)
            .map_or(0, |byte| usize::from(byte >> 4) * 4),
        UDP => udp::HEADER,
        ICMP | ICMPV6 => icmp::HEADER,
        _ => 0,
    };
    let len = (datagram.upper + transport).min(datagram.end);
    let front = datagram.packet.front_mut(len);
    datagram.ttl = datagram.ttl.saturating_sub(1);
    if datagram.dst.is_ipv6() {
        front[7] = datagram.ttl;
        return;
    }
    // RFC 1624: the checksum's complement grows by what the sum loses.
    let sum = u32::from(be16(front, 10)) + 0x0100;
    let sum = (sum & 0xffff) + (sum >> 16);
    front[8] = datagram.ttl;
    front[10..12].copy_from_slice(&(sum as u16).to_be_bytes());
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

    fn route(offload: bool) -> Route {
        Route {
            src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            ttl: 64,
            tos: 0,
            dont_fragment: true,
            offload,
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
        parse(packet).unwrap()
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
    fn a_checksum_can_be_left_out() {
        let packet = udp_packet(&route(true), b"data");
        let wire = packet.to_wire();
        assert_eq!(&wire[26..28], &[0, 0]);
        let (_, data) = datagram(packet).udp().unwrap();
        assert_eq!(data.to_vec(), b"data");
    }

    #[test]
    fn a_tunnel_may_take_udp_of_ipv6_without_a_checksum() {
        let route = Route {
            src: IpAddr::V6(Ipv6Addr::LOCALHOST),
            dst: IpAddr::V6(Ipv6Addr::LOCALHOST),
            ..route(false)
        };
        let mut wire = udp_packet(&route, b"data").to_wire();
        let at = ipv6::HEADER + 6;
        let read = |wire: &[u8]| datagram(Packet::from_wire(Bytes::copy_from(wire)));
        assert_eq!(read(&wire).udp_unsummed().err(), Some(Malformed::Checksum));
        wire[at..at + 2].fill(0);
        assert_eq!(read(&wire).udp().err(), Some(Malformed::Checksum));
        let (header, data) = read(&wire).udp_unsummed().unwrap();
        assert_eq!(header.dst_port, 2000);
        assert_eq!(data.to_vec(), b"data");
    }

    #[test]
    fn short_udp_length_is_rejected() {
        let mut wire = udp_packet(&route(false), b"data").to_wire();
        wire[24..26].copy_from_slice(&40u16.to_be_bytes());
        let parsed = datagram(Packet::from_wire(Bytes::from_vec(wire)));
        assert_eq!(parsed.udp().err(), Some(Malformed::Truncated));
    }

    #[test]
    fn a_hop_moves_headers_and_not_the_payload() {
        for route in [
            route(false),
            Route {
                src: IpAddr::V6(Ipv6Addr::LOCALHOST),
                dst: IpAddr::V6(Ipv6Addr::LOCALHOST),
                ..route(false)
            },
        ] {
            let wire = Bytes::from_vec(udp_packet(&route, &[7; 500]).to_wire());
            let mut passing = datagram(Packet::from_wire(wire.clone()));
            for hop in 1..=64 {
                decrement_ttl(&mut passing);
                // The IPv4 header checksum is checked here.
                let seen = datagram(passing.packet.clone());
                assert_eq!(seen.ttl, 64 - hop);
                assert_eq!(seen.udp().unwrap().1.len(), 500);
            }
            let headers = passing.upper + udp::HEADER;
            let payload = passing.packet.payload.pieces()[0].as_slice();
            assert_eq!(payload.as_ptr(), wire.as_slice()[headers..].as_ptr());
        }
    }
}
