//! The IPv4 header of RFC 791.

use core::net::Ipv4Addr;

use super::{be16, Malformed, Result};
use crate::checksum;

pub const HEADER: usize = 20;
/// The largest datagram the 16-bit total length allows.
pub const MAX_DATAGRAM: usize = 65535;

const MORE_FRAGMENTS: u16 = 0x2000;
const DONT_FRAGMENT: u16 = 0x4000;
const OFFSET_MASK: u16 = 0x1fff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub tos: u8,
    /// The header's length with options.
    pub header_len: usize,
    /// The datagram's length, header included.
    pub total_len: usize,
    pub id: u16,
    pub more_fragments: bool,
    /// The fragment's offset in bytes.
    pub fragment_offset: usize,
    pub ttl: u8,
    pub protocol: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

impl Header {
    /// Parses the header at the front of `bytes`, which holds at least
    /// `available` bytes of the datagram. Checks the header checksum
    /// unless `trusted`.
    pub fn parse(bytes: &[u8], available: usize, trusted: bool) -> Result<Header> {
        if bytes.len() < HEADER {
            return Err(Malformed::Truncated);
        }
        if bytes[0] >> 4 != 4 {
            return Err(Malformed::BadField);
        }
        let header_len = usize::from(bytes[0] & 0xf) * 4;
        let total_len = usize::from(be16(bytes, 2));
        if header_len < HEADER || total_len < header_len {
            return Err(Malformed::BadField);
        }
        if bytes.len() < header_len || available < total_len {
            return Err(Malformed::Truncated);
        }
        if !trusted && checksum::of(&bytes[..header_len]) != 0 {
            return Err(Malformed::Checksum);
        }
        let flags = be16(bytes, 6);
        if flags & 0x8000 != 0 {
            // The reserved flag must be zero.
            return Err(Malformed::BadField);
        }
        Ok(Header {
            tos: bytes[1],
            header_len,
            total_len,
            id: be16(bytes, 4),
            more_fragments: flags & MORE_FRAGMENTS != 0,
            fragment_offset: usize::from(flags & OFFSET_MASK) * 8,
            ttl: bytes[8],
            protocol: bytes[9],
            src: Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[12..16]).expect("4 bytes")),
            dst: Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[16..20]).expect("4 bytes")),
        })
    }

    pub fn is_fragment(&self) -> bool {
        self.more_fragments || self.fragment_offset != 0
    }

    /// Writes a 20-byte header with don't-fragment set, its checksum
    /// computed unless `trusted`.
    pub fn emit(&self, out: &mut [u8], trusted: bool) {
        out[0] = 0x45;
        out[1] = self.tos;
        out[2..4].copy_from_slice(&(self.total_len as u16).to_be_bytes());
        out[4..6].copy_from_slice(&self.id.to_be_bytes());
        let mut flags = (self.fragment_offset / 8) as u16 & OFFSET_MASK;
        if self.more_fragments {
            flags |= MORE_FRAGMENTS;
        } else if self.fragment_offset == 0 {
            flags |= DONT_FRAGMENT;
        }
        out[6..8].copy_from_slice(&flags.to_be_bytes());
        out[8] = self.ttl;
        out[9] = self.protocol;
        out[10..12].fill(0);
        out[12..16].copy_from_slice(&self.src.octets());
        out[16..20].copy_from_slice(&self.dst.octets());
        if !trusted {
            let sum = checksum::of(&out[..HEADER]);
            out[10..12].copy_from_slice(&sum.to_be_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            tos: 0x10,
            header_len: HEADER,
            total_len: 60,
            id: 7,
            more_fragments: false,
            fragment_offset: 0,
            ttl: 64,
            protocol: 6,
            src: Ipv4Addr::new(127, 0, 0, 1),
            dst: Ipv4Addr::new(127, 0, 0, 2),
        }
    }

    #[test]
    fn round_trip_with_checksum() {
        let mut bytes = [0u8; 60];
        sample().emit(&mut bytes, false);
        assert_eq!(Header::parse(&bytes, 60, false), Ok(sample()));
        bytes[8] = 63;
        assert_eq!(Header::parse(&bytes, 60, false), Err(Malformed::Checksum));
        assert!(Header::parse(&bytes, 60, true).is_ok());
    }

    #[test]
    fn lengths_are_checked() {
        let mut bytes = [0u8; 60];
        sample().emit(&mut bytes, true);
        assert_eq!(Header::parse(&bytes, 59, true), Err(Malformed::Truncated));
        assert_eq!(
            Header::parse(&bytes[..19], 60, true),
            Err(Malformed::Truncated)
        );
        bytes[0] = 0x44;
        assert_eq!(Header::parse(&bytes, 60, true), Err(Malformed::BadField));
        bytes[0] = 0x4f;
        assert_eq!(
            Header::parse(&bytes[..40], 60, true),
            Err(Malformed::Truncated)
        );
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(Header::parse(&bytes, 60, true), Err(Malformed::BadField));
        bytes[0] = 0x65;
        assert_eq!(Header::parse(&bytes, 60, true), Err(Malformed::BadField));
    }
}
