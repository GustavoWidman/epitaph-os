//! The Internet checksum of RFC 1071: the ones' complement of the ones'
//! complement sum of 16-bit words, over a pseudo-header for the transport
//! protocols.

use core::net::IpAddr;

use crate::bytes::{Payload, View};

/// A running ones' complement sum. Bytes may arrive in pieces of any
/// length; an odd piece leaves its last byte waiting for the next one.
#[derive(Clone, Copy, Default)]
pub struct Sum {
    sum: u64,
    odd: Option<u8>,
}

impl Sum {
    pub fn new() -> Sum {
        Sum::default()
    }

    pub fn add(&mut self, mut data: &[u8]) {
        if let Some(high) = self.odd.take() {
            let Some((&low, rest)) = data.split_first() else {
                self.odd = Some(high);
                return;
            };
            self.sum += u64::from(u16::from_be_bytes([high, low]));
            data = rest;
        }
        let mut words = data.chunks_exact(8);
        for word in &mut words {
            let value = u64::from_be_bytes(word.try_into().expect("8 bytes"));
            self.sum += value >> 32;
            self.sum += value & 0xffff_ffff;
        }
        let mut rest = words.remainder();
        while rest.len() >= 2 {
            self.sum += u64::from(u16::from_be_bytes([rest[0], rest[1]]));
            rest = &rest[2..];
        }
        if let [last] = rest {
            self.odd = Some(*last);
        }
    }

    pub fn add_u16(&mut self, value: u16) {
        self.add(&value.to_be_bytes());
    }

    pub fn add_payload(&mut self, payload: &Payload) {
        for piece in payload.pieces() {
            self.add(piece.as_slice());
        }
    }

    pub fn add_view(&mut self, view: &View) {
        for piece in view.pieces() {
            self.add(piece);
        }
    }

    /// The pseudo-header of RFC 768 and RFC 793 for IPv4, or of RFC 8200
    /// for IPv6.
    pub fn add_pseudo(&mut self, src: IpAddr, dst: IpAddr, protocol: u8, length: usize) {
        match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                self.add(&src.octets());
                self.add(&dst.octets());
                self.add(&[0, protocol]);
                self.add_u16(length as u16);
            }
            _ => {
                self.add(&ip_octets(src));
                self.add(&ip_octets(dst));
                self.add(&(length as u32).to_be_bytes());
                self.add(&[0, 0, 0, protocol]);
            }
        }
    }

    /// The checksum field's value: the complement of the folded sum.
    pub fn finish(mut self) -> u16 {
        if let Some(high) = self.odd.take() {
            self.sum += u64::from(u16::from_be_bytes([high, 0]));
        }
        let mut sum = self.sum;
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
}

/// An address as the 16 bytes of IPv6, IPv4 ones mapped.
pub fn ip_octets(address: IpAddr) -> [u8; 16] {
    match address {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// The checksum of `data` alone, as an IPv4 header carries it.
pub fn of(data: &[u8]) -> u16 {
    let mut sum = Sum::new();
    sum.add(data);
    sum.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // The example of RFC 1071 section 3: the sum is 0xddf2.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(of(&data), !0xddf2);
    }

    #[test]
    fn pieces_sum_like_the_whole() {
        let data: alloc::vec::Vec<u8> = (0..=255u8).cycle().take(1001).collect();
        let whole = of(&data);
        for split in [0, 1, 3, 7, 8, 9, 500, 1000, 1001] {
            let mut sum = Sum::new();
            sum.add(&data[..split]);
            sum.add(&data[split..]);
            assert_eq!(sum.finish(), whole, "split at {split}");
        }
        let mut sum = Sum::new();
        for byte in &data {
            sum.add(core::slice::from_ref(byte));
        }
        assert_eq!(sum.finish(), whole);
    }

    #[test]
    fn a_header_with_its_checksum_sums_to_zero() {
        let mut header = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0x00,
            0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let checksum = of(&header);
        assert_eq!(checksum, 0xb861);
        header[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(of(&header), 0);
    }
}
