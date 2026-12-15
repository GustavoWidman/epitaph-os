//! The Ethernet II header and MAC addresses.
//!
//! A frame here is what a driver hands up or down without its frame check
//! sequence: the device computes and strips that.

use alloc::vec::Vec;
use core::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use super::{be16, Malformed, Result};
use crate::Packet;

pub const HEADER: usize = 14;
/// The length of a VLAN tag, between the addresses and the ethertype.
pub const TAG: usize = 4;
/// The shortest frame on the wire, without the frame check sequence;
/// shorter ones are padded with zeros.
pub const MIN_FRAME: usize = 60;

/// Ethertypes.
pub mod ethertype {
    pub const IPV4: u16 = 0x0800;
    pub const ARP: u16 = 0x0806;
    pub const IPV6: u16 = 0x86dd;
    /// An 802.1Q tag, or an 802.1ad one: the frame belongs to a VLAN.
    pub const VLAN: u16 = 0x8100;
    pub const QINQ: u16 = 0x88a8;
    /// Values below this are an 802.3 length, not an ethertype.
    pub const MIN: u16 = 0x0600;
}

/// A MAC address.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const BROADCAST: Mac = Mac([0xff; 6]);
    pub const ZERO: Mac = Mac([0; 6]);

    pub fn is_broadcast(self) -> bool {
        self == Mac::BROADCAST
    }

    /// The group bit: multicast, broadcast included.
    pub fn is_multicast(self) -> bool {
        self.0[0] & 1 != 0
    }

    pub fn is_zero(self) -> bool {
        self == Mac::ZERO
    }

    /// An address one station owns: neither a group nor zero.
    pub fn is_unicast(self) -> bool {
        !self.is_multicast() && !self.is_zero()
    }

    /// The MAC an IPv4 multicast group maps to, RFC 1112: 01:00:5e and
    /// the group's low 23 bits.
    pub fn ipv4_multicast(group: Ipv4Addr) -> Mac {
        let [_, b, c, d] = group.octets();
        Mac([0x01, 0x00, 0x5e, b & 0x7f, c, d])
    }

    /// The MAC an IPv6 multicast group maps to, RFC 2464: 33:33 and the
    /// group's low 32 bits.
    pub fn ipv6_multicast(group: Ipv6Addr) -> Mac {
        let o = group.octets();
        Mac([0x33, 0x33, o[12], o[13], o[14], o[15]])
    }

    pub fn from_slice(bytes: &[u8]) -> Mac {
        Mac(bytes[..6].try_into().expect("6 bytes"))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The VLAN a frame is in, and its priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    /// [`ethertype::VLAN`] or [`ethertype::QINQ`].
    pub protocol: u16,
    /// The priority in the top three bits, a drop hint, and the VLAN's
    /// number in the low twelve: zero for a frame that has a priority and no
    /// VLAN.
    pub control: u16,
}

impl Tag {
    pub fn vid(self) -> u16 {
        self.control & 0xfff
    }

    /// The tag with the number `vid`.
    pub fn with_vid(self, vid: u16) -> Tag {
        Tag {
            control: self.control & !0xfff | vid & 0xfff,
            ..self
        }
    }

    pub fn emit(&self) -> [u8; TAG] {
        let [a, b] = self.protocol.to_be_bytes();
        let [c, d] = self.control.to_be_bytes();
        [a, b, c, d]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub dst: Mac,
    pub src: Mac,
    /// The outermost VLAN tag.
    pub tag: Option<Tag>,
    /// What the frame carries; an 802.3 frame has its length here, below
    /// [`ethertype::MIN`], and one with two tags the second one's protocol.
    pub ethertype: u16,
}

impl Header {
    /// The header of a frame in no VLAN.
    pub fn new(dst: Mac, src: Mac, ethertype: u16) -> Header {
        Header {
            dst,
            src,
            tag: None,
            ethertype,
        }
    }

    /// Parses the header at the front of a frame. The payload is the rest
    /// of the frame, padding included: the protocol inside knows its own
    /// length.
    pub fn parse(bytes: &[u8]) -> Result<Header> {
        if bytes.len() < HEADER {
            return Err(Malformed::Truncated);
        }
        let mut header = Header::new(
            Mac::from_slice(&bytes[0..6]),
            Mac::from_slice(&bytes[6..12]),
            be16(bytes, 12),
        );
        if matches!(header.ethertype, ethertype::VLAN | ethertype::QINQ) {
            if bytes.len() < HEADER + TAG {
                return Err(Malformed::Truncated);
            }
            header.tag = Some(Tag {
                protocol: header.ethertype,
                control: be16(bytes, 14),
            });
            header.ethertype = be16(bytes, 16);
        }
        Ok(header)
    }

    /// Takes the tag at the front of `packet`, the frame's, into the header if
    /// that has none: what is left of a frame with two when its outer one went.
    #[inline]
    pub fn take_tag(&mut self, packet: &mut Packet) {
        if self.tag.is_some() || !matches!(self.ethertype, ethertype::VLAN | ethertype::QINQ) {
            return;
        }
        if let Some(&[a, b, c, d]) = packet.front().first_chunk() {
            self.tag = Some(Tag {
                protocol: self.ethertype,
                control: u16::from_be_bytes([a, b]),
            });
            self.ethertype = u16::from_be_bytes([c, d]);
            packet.advance(TAG);
        }
    }

    /// The header's length: what it carries follows.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        match self.tag {
            Some(_) => HEADER + TAG,
            None => HEADER,
        }
    }

    /// Writes the header to the front of `out`.
    pub fn emit(&self, out: &mut [u8]) {
        out[0..6].copy_from_slice(&self.dst.0);
        out[6..12].copy_from_slice(&self.src.0);
        let mut at = 12;
        if let Some(tag) = self.tag {
            out[at..at + TAG].copy_from_slice(&tag.emit());
            at += TAG;
        }
        out[at..at + 2].copy_from_slice(&self.ethertype.to_be_bytes());
    }
}

/// The zero bytes a frame of `length` bytes needs to reach [`MIN_FRAME`].
pub fn padding(length: usize) -> usize {
    MIN_FRAME.saturating_sub(length)
}

/// A whole frame: the header, then `payload`, padded to [`MIN_FRAME`].
pub fn frame(header: &Header, payload: &[u8]) -> Vec<u8> {
    let length = header.len() + payload.len();
    let mut out = alloc::vec![0; length + padding(length)];
    header.emit(&mut out);
    out[header.len()..length].copy_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn address_classes_and_display() {
        let station = Mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        assert!(station.is_unicast());
        assert!(!station.is_multicast());
        assert!(Mac::BROADCAST.is_broadcast() && Mac::BROADCAST.is_multicast());
        assert!(!Mac::BROADCAST.is_unicast());
        assert!(Mac::ZERO.is_zero() && !Mac::ZERO.is_unicast());
        assert!(Mac([0x01, 0, 0x5e, 0, 0, 1]).is_multicast());
        assert_eq!(station.to_string(), "52:54:00:12:34:56");
        assert_eq!(alloc::format!("{:?}", Mac::BROADCAST), "ff:ff:ff:ff:ff:ff");
    }

    #[test]
    fn multicast_mappings() {
        // 224.0.0.251 and 239.128.0.251 share a MAC: the 24th bit is lost.
        let mdns = Mac([0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
        assert_eq!(Mac::ipv4_multicast(Ipv4Addr::new(224, 0, 0, 251)), mdns);
        assert_eq!(Mac::ipv4_multicast(Ipv4Addr::new(239, 128, 0, 251)), mdns);
        let solicited: Ipv6Addr = "ff02::1:ff12:3456".parse().unwrap();
        assert_eq!(
            Mac::ipv6_multicast(solicited),
            Mac([0x33, 0x33, 0xff, 0x12, 0x34, 0x56])
        );
    }

    #[test]
    fn frames_are_padded_and_parse_back() {
        let header = Header::new(Mac::BROADCAST, Mac([2, 0, 0, 0, 0, 1]), ethertype::ARP);
        let short = frame(&header, &[1, 2, 3]);
        assert_eq!(short.len(), MIN_FRAME);
        assert_eq!(&short[HEADER..HEADER + 4], &[1, 2, 3, 0]);
        assert_eq!(Header::parse(&short), Ok(header));
        let long = frame(&header, &[7; 100]);
        assert_eq!(long.len(), HEADER + 100);
        assert_eq!(
            Header::parse(&long[..HEADER - 1]),
            Err(Malformed::Truncated)
        );
    }

    #[test]
    fn a_tag_is_part_of_the_header() {
        let mut bytes = [0u8; MIN_FRAME];
        bytes[12..18].copy_from_slice(&[0x81, 0x00, 0x60, 0x05, 0x08, 0x00]);
        let header = Header::parse(&bytes).unwrap();
        assert_eq!(header.ethertype, ethertype::IPV4);
        assert_eq!(header.len(), HEADER + TAG);
        let tag = header.tag.unwrap();
        assert_eq!((tag.protocol, tag.vid()), (ethertype::VLAN, 5));
        assert_eq!(tag.with_vid(9).control, 0x6009);
        let mut out = [0u8; HEADER + TAG];
        header.emit(&mut out);
        assert_eq!(out, bytes[..HEADER + TAG]);
        assert_eq!(frame(&header, &[7; 100])[HEADER + TAG..], [7; 100]);
        assert!(Header::parse(&bytes[..HEADER + TAG - 1]).is_err());
    }
}
