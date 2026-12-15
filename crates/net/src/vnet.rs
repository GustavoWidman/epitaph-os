//! The header virtio network devices and TUN devices put in front of a
//! packet, `struct virtio_net_hdr`: whether its transport checksum is
//! still to compute, and how to cut a super-segment.

use crate::{
    bytes::{Checksum, Packet},
    checksum::Sum,
    gso::{self, Headers},
    wire::{protocol, Malformed, Result},
};

/// The header's length, without the count of buffers that some devices
/// add.
pub const LEN: usize = 10;

/// `flags`.
pub const NEEDS_CSUM: u8 = 1;
pub const DATA_VALID: u8 = 2;

/// `gso_type`.
pub const GSO_NONE: u8 = 0;
pub const GSO_TCPV4: u8 = 1;
pub const GSO_TCPV6: u8 = 4;
/// Datagrams of UDP over either.
pub const GSO_UDP_L4: u8 = 5;
/// The super-segment has CWR set, to keep on its first segment.
pub const GSO_ECN: u8 = 0x80;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub flags: u8,
    pub gso_type: u8,
    /// The length of the headers of a super-segment, a hint.
    pub hdr_len: u16,
    /// The payload of each segment.
    pub gso_size: u16,
    /// Where the checksum's data starts, and the field from there.
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl Header {
    /// The header in the byte order of `legacy` devices on this machine and
    /// of every later one.
    pub fn parse(bytes: &[u8; LEN]) -> Header {
        let field = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        Header {
            flags: bytes[0],
            gso_type: bytes[1],
            hdr_len: field(2),
            gso_size: field(4),
            csum_start: field(6),
            csum_offset: field(8),
        }
    }

    pub fn emit(&self) -> [u8; LEN] {
        let mut out = [0; LEN];
        out[0] = self.flags;
        out[1] = self.gso_type;
        for (at, field) in [
            (2, self.hdr_len),
            (4, self.gso_size),
            (6, self.csum_start),
            (8, self.csum_offset),
        ] {
            out[at..at + 2].copy_from_slice(&field.to_le_bytes());
        }
        out
    }

    /// Marks `packet`, which followed this header and `link` bytes of link
    /// header, with what the header says of it. A checksum the stack would
    /// not finish itself on the way out is computed here.
    pub fn apply(&self, link: usize, packet: &mut Packet) -> Result<()> {
        let gso = self.gso_type & !GSO_ECN;
        if self.flags & NEEDS_CSUM == 0 && gso == GSO_NONE {
            if self.flags & DATA_VALID != 0 {
                packet.checksum = Checksum::Valid;
            }
            return Ok(());
        }
        let headers = Headers::parse(packet);
        if gso != GSO_NONE {
            let headers = headers?;
            let data = packet.len() - headers.end;
            let size = usize::from(self.gso_size);
            let tcp = headers.protocol == protocol::TCP;
            let right = match gso {
                GSO_TCPV4 => tcp && headers.dst.is_ipv4(),
                GSO_TCPV6 => tcp && headers.dst.is_ipv6(),
                GSO_UDP_L4 => !tcp && data <= size * gso::MOST_DATAGRAMS,
                _ => false,
            };
            if !right || size == 0 || headers.end > crate::bytes::HEAD {
                return Err(Malformed::BadField);
            }
            packet.checksum = Checksum::Missing;
            if data > size {
                packet.gso = Some(self.gso_size);
            }
            return Ok(());
        }
        let start = usize::from(self.csum_start)
            .checked_sub(link)
            .ok_or(Malformed::BadField)?;
        let at = start + usize::from(self.csum_offset);
        if at + 2 > packet.len() {
            return Err(Malformed::Truncated);
        }
        if headers.is_ok_and(|h| h.upper == start && h.upper + h.checksum_offset() == at) {
            packet.checksum = Checksum::Missing;
            return Ok(());
        }
        let mut sum = Sum::new();
        sum.add_view(&crate::View::new(&[], packet).slice(start..packet.len()));
        let value = sum.finish();
        // Enough of the front for whatever header the field is in.
        let front = (at + 2).max(packet.len().min(crate::bytes::HEAD));
        packet.front_mut(front)[at..at + 2].copy_from_slice(&value.to_be_bytes());
        Ok(())
    }

    /// The header for `packet` behind `link` bytes of link header, for a
    /// reader that finishes checksums and cuts super-segments. Leaves the
    /// packet's checksum as the header says.
    pub fn describe(link: usize, packet: &mut Packet) -> Result<Header> {
        if packet.checksum != Checksum::Missing {
            let valid = packet.checksum == Checksum::Valid;
            return Ok(Header {
                flags: if valid { DATA_VALID } else { 0 },
                ..Header::default()
            });
        }
        let offload = gso::partial_checksum(packet)?;
        let mut header = Header {
            flags: NEEDS_CSUM,
            csum_start: (link + offload.csum_start) as u16,
            csum_offset: offload.csum_offset as u16,
            ..Header::default()
        };
        if let Some(mss) = packet.gso {
            let udp = gso::is_udp(packet);
            header.gso_type = match packet.front()[0] >> 4 {
                _ if udp => GSO_UDP_L4,
                4 => GSO_TCPV4,
                _ => GSO_TCPV6,
            };
            if !udp && packet.front()[offload.csum_start + 13] & 0x80 != 0 {
                header.gso_type |= GSO_ECN;
            }
            header.hdr_len = (link + offload.header_len) as u16;
            header.gso_size = mss;
        }
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ip::{self, Route},
        Bytes, Payload,
    };
    use alloc::{vec, vec::Vec};

    const LINK: usize = 14;

    fn tcp(v6: bool, length: usize) -> Packet {
        let (src, dst) = if v6 {
            ("fd00::1", "fd00::2")
        } else {
            ("10.0.0.1", "10.0.0.2")
        };
        let mut header = [0u8; 20];
        header[12] = 5 << 4;
        let data: Vec<u8> = (0..length).map(|i| i as u8).collect();
        let route = Route {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            ttl: 64,
            tos: 0,
            dont_fragment: true,
            offload: true,
        };
        let payload = Payload::from_bytes(Bytes::from_vec(data));
        ip::build(&route, ip::TCP, &header, 16, payload)
    }

    #[test]
    fn datagrams_survive_the_trip() {
        let route = Route {
            src: "10.0.0.1".parse().unwrap(),
            dst: "10.0.0.2".parse().unwrap(),
            ttl: 64,
            tos: 0,
            dont_fragment: true,
            offload: true,
        };
        let payload = Payload::from_bytes(Bytes::from_vec(vec![3; 2500]));
        let udp = [0, 1, 0, 2, 0x09, 0xcc, 0, 0];
        let mut packet = ip::build(&route, ip::UDP, &udp, 6, payload);
        packet.gso = Some(1000);
        let header = Header::describe(LINK, &mut packet).unwrap();
        assert_eq!(header.gso_type, GSO_UDP_L4);
        assert_eq!(usize::from(header.hdr_len), LINK + 28);
        let mut arrived = Packet::from_wire(Bytes::from_vec(packet.to_wire()));
        header.apply(LINK, &mut arrived).unwrap();
        assert_eq!(arrived.gso, Some(1000));
        // TCP's type, and more datagrams than a packet has.
        let tcp = Header {
            gso_type: GSO_TCPV4,
            ..header
        };
        let many = Header {
            gso_size: 19,
            ..header
        };
        for bad in [tcp, many] {
            assert!(bad.apply(LINK, &mut arrived.clone()).is_err());
        }
    }

    #[test]
    fn a_super_segment_survives_the_trip() {
        for v6 in [false, true] {
            let mut packet = tcp(v6, 5000);
            packet.gso = Some(1400);
            let header = Header::describe(LINK, &mut packet).unwrap();
            let network = if v6 { 40 } else { 20 };
            assert_eq!(
                header,
                Header {
                    flags: NEEDS_CSUM,
                    gso_type: if v6 { GSO_TCPV6 } else { GSO_TCPV4 },
                    hdr_len: LINK as u16 + network + 20,
                    gso_size: 1400,
                    csum_start: LINK as u16 + network,
                    csum_offset: 16,
                }
            );
            assert_eq!(Header::parse(&header.emit()), header);
            let mut arrived = Packet::from_wire(Bytes::from_vec(packet.to_wire()));
            header.apply(LINK, &mut arrived).unwrap();
            assert_eq!(arrived.checksum, Checksum::Missing);
            assert_eq!(arrived.gso, Some(1400));
            for mut segment in gso::segment(&arrived, 1400).unwrap() {
                gso::finish_checksum(&mut segment).unwrap();
                let wire = Packet::from_wire(Bytes::from_vec(segment.to_wire()));
                ip::parse(wire).unwrap().tcp().unwrap();
            }
            // The other family's type, a size of none, an unknown type.
            for bad in [
                Header {
                    gso_type: header.gso_type ^ 5,
                    ..header
                },
                Header {
                    gso_size: 0,
                    ..header
                },
                Header {
                    gso_type: 3,
                    ..header
                },
            ] {
                assert!(bad.apply(LINK, &mut arrived.clone()).is_err());
            }
        }
    }

    #[test]
    fn a_checksum_the_stack_does_not_know_is_computed() {
        // ICMP, whose checksum covers no pseudo-header.
        let mut wire = tcp(false, 101).to_wire();
        wire[9] = ip::ICMP;
        wire[10..12].fill(0);
        let sum = crate::checksum::of(&wire[..20]);
        wire[10..12].copy_from_slice(&sum.to_be_bytes());
        wire[22..24].fill(0);
        let header = Header {
            flags: NEEDS_CSUM,
            csum_start: 20,
            csum_offset: 2,
            ..Header::default()
        };
        let mut packet = Packet::from_wire(Bytes::from_vec(wire));
        header.apply(0, &mut packet).unwrap();
        assert_eq!(packet.checksum, Checksum::Unchecked);
        ip::parse(packet.clone()).unwrap().icmp().unwrap();
        // Past the packet, and before it.
        for (start, offset, link) in [(140, 0, 0), (u16::MAX, u16::MAX, 0), (4, 0, 14)] {
            let header = Header {
                csum_start: start,
                csum_offset: offset,
                ..header
            };
            assert!(header.apply(link, &mut packet.clone()).is_err());
        }
    }

    #[test]
    fn what_is_known_of_a_checksum_is_passed_on() {
        let mut packet = tcp(false, 10);
        for (checksum, flags) in [
            (Checksum::Unchecked, 0),
            (Checksum::Valid, DATA_VALID),
            (Checksum::Missing, NEEDS_CSUM),
        ] {
            packet.checksum = checksum;
            let header = Header::describe(0, &mut packet).unwrap();
            assert_eq!(header.flags, flags);
            let mut arrived = Packet::from_wire(Bytes::from_vec(packet.to_wire()));
            header.apply(0, &mut arrived).unwrap();
            assert_eq!(arrived.checksum, checksum);
        }
    }
}
