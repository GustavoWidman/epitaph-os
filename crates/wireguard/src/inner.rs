//! The packets inside: how much longer they get, where one that came says
//! it is from, and what the two headers tell each other about congestion.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;

/// The bits of the traffic class that tell of congestion.
const ECN: u8 = 3;
/// Its sender understands them.
const CAPABLE: u8 = 2;
/// There was congestion on the way.
const CONGESTED: u8 = 3;

/// How many zeroes follow a packet of `len` bytes, so that its length tells
/// less. It gets no longer than `mtu` for it.
pub fn padding(len: usize, mtu: usize) -> usize {
    if mtu == 0 {
        return len.next_multiple_of(16) - len;
    }
    // Of a packet that is longer than the MTU, what is over.
    let len = if len > mtu { len % mtu } else { len };
    mtu.min(len.next_multiple_of(16)) - len
}

/// A packet that came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inner {
    pub source: IpAddr,
    /// How long it is without what was put behind it.
    pub len: usize,
    /// Its traffic class.
    pub class: u8,
}

/// Why a peer cannot have meant a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dishonest {
    /// It is neither IPv4 nor IPv6.
    Type,
    /// It says to be longer than it is, or too short.
    Length,
}

/// Reads the start of a packet of `len` bytes, `head`, which is all of it or
/// at least an IPv6 header.
pub fn read(head: &[u8], len: usize) -> Result<Inner, Dishonest> {
    let v4 = head
        .first_chunk::<IPV4_HEADER>()
        .filter(|head| head[0] >> 4 == 4);
    let v6 = head
        .first_chunk::<IPV6_HEADER>()
        .filter(|head| head[0] >> 4 == 6);
    let inner = if let Some(v4) = v4 {
        Inner {
            source: Ipv4Addr::new(v4[12], v4[13], v4[14], v4[15]).into(),
            len: u16::from_be_bytes([v4[2], v4[3]]).into(),
            class: v4[1],
        }
    } else if let Some(v6) = v6 {
        let source: [u8; 16] = v6[8..24].try_into().expect("an address");
        Inner {
            source: Ipv6Addr::from(source).into(),
            len: usize::from(u16::from_be_bytes([v6[4], v6[5]])) + IPV6_HEADER,
            class: v6[0] << 4 | v6[1] >> 4,
        }
    } else {
        return Err(Dishonest::Type);
    };
    match (IPV4_HEADER..=len).contains(&inner.len) {
        true => Ok(inner),
        false => Err(Dishonest::Length),
    }
}

/// The traffic class of the packet around one of `class`. It repeats what
/// the inner one says of congestion, and nothing else, which would tell
/// strangers of the traffic.
pub fn outer_class(class: u8) -> u8 {
    match class & ECN {
        CONGESTED => CAPABLE,
        ecn => ecn,
    }
}

/// Marks `packet`, which came in one of the class `outer`, as congested if
/// that one was and if its own sender understands it.
pub fn mark(outer: u8, packet: &mut [u8]) {
    let Some([first, second, ..]) = packet.first_chunk_mut::<IPV4_HEADER>() else {
        return;
    };
    let v4 = *first >> 4 == 4;
    let shift = if v4 { 0 } else { 4 };
    let ecn = *second >> shift & ECN;
    if outer & ECN != CONGESTED || ecn == 0 {
        return;
    }
    *second |= CONGESTED << shift;
    if v4 {
        // RFC 1624: the checksum loses what its sum gains.
        let gained = u32::from(CONGESTED - ecn);
        let sum = u32::from(u16::from_be_bytes([packet[10], packet[11]])) + 0xffff - gained;
        let sum = (sum & 0xffff) + (sum >> 16);
        packet[10..12].copy_from_slice(&(sum as u16).to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_stays_within_the_mtu() {
        assert_eq!(padding(0, 1420), 0);
        assert_eq!(padding(1, 1420), 15);
        assert_eq!(padding(1408, 1420), 0);
        assert_eq!(padding(1409, 1420), 11);
        assert_eq!(padding(1420, 1420), 0);
        assert_eq!(padding(1421, 1420), 15);
        assert_eq!(padding(2840, 1420), 0);
        assert_eq!(padding(1421, 0), 3);
    }

    #[test]
    fn a_packet_says_where_it_is_from() {
        let mut packet = [0; 64];
        packet[0] = 0x45;
        packet[1] = 0xb9;
        packet[2..4].copy_from_slice(&50u16.to_be_bytes());
        packet[12..16].copy_from_slice(&[192, 0, 2, 7]);
        let inner = Inner {
            source: "192.0.2.7".parse().unwrap(),
            len: 50,
            class: 0xb9,
        };
        assert_eq!(read(&packet, 64), Ok(inner));
        assert_eq!(read(&packet, 50), Ok(inner));
        assert_eq!(read(&packet, 49), Err(Dishonest::Length));
        assert_eq!(read(&packet[..19], 19), Err(Dishonest::Type));
        packet[3] = 19;
        assert_eq!(read(&packet, 64), Err(Dishonest::Length));

        packet[..2].copy_from_slice(&[0x6b, 0x90]);
        packet[4..6].copy_from_slice(&24u16.to_be_bytes());
        packet[8..24].fill(0x11);
        let inner = Inner {
            source: "1111:1111:1111:1111:1111:1111:1111:1111".parse().unwrap(),
            len: 64,
            class: 0xb9,
        };
        assert_eq!(read(&packet, 64), Ok(inner));
        assert_eq!(read(&packet, 63), Err(Dishonest::Length));
        assert_eq!(read(&packet[..39], 39), Err(Dishonest::Type));
        packet[0] = 0x50;
        assert_eq!(read(&packet, 64), Err(Dishonest::Type));
        assert_eq!(read(&[], 0), Err(Dishonest::Type));
    }

    /// The sum of an IPv4 header, whose checksum is right if this is.
    fn sum(header: &[u8]) -> u32 {
        let words = header.chunks(2).map(|word| [word[0], word[1]]);
        let sum: u32 = words.map(|word| u32::from(u16::from_be_bytes(word))).sum();
        (sum & 0xffff) + (sum >> 16)
    }

    #[test]
    fn congestion_passes_through() {
        assert_eq!([0xb8, 0xb9, 0xba, 0xbb].map(outer_class), [0, 1, 2, 2]);
        for (outer, ecn) in (0..4).flat_map(|outer| (0..4).map(move |ecn| (outer, ecn))) {
            let marked = if outer == 3 && ecn != 0 { 3 } else { ecn };
            for id in [0u16, 0x4321, 0xba46, 0xba47, 0xffff] {
                let mut v4 = [0; 20];
                v4[..6].copy_from_slice(&[0x45, 0xb8 | ecn, 0, 20, (id >> 8) as u8, id as u8]);
                let checksum = !(sum(&v4) as u16);
                v4[10..12].copy_from_slice(&checksum.to_be_bytes());
                mark(outer, &mut v4);
                assert_eq!(read(&v4, 20).unwrap().class, 0xb8 | marked);
                assert_eq!(sum(&v4), 0xffff);
            }
            let mut v6 = [0; 40];
            v6[..2].copy_from_slice(&[0x6b, 0x8f | ecn << 4]);
            mark(outer, &mut v6);
            assert_eq!(read(&v6, 40).unwrap().class, 0xb8 | marked);
            assert_eq!(v6[1] & 0xf, 0xf);
            assert_eq!(v6[2..], [0; 38]);
        }
        mark(3, &mut [0x45; 19]);
        mark(3, &mut []);
    }
}
