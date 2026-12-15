//! The IPv6 header of RFC 8200 and the walk over its extension headers.

use core::net::Ipv6Addr;

use super::{be16, protocol, Malformed, Result};

pub const HEADER: usize = 40;
/// The MTU every link has at least.
pub const MIN_MTU: usize = 1280;
/// The most extension headers one packet may chain before it is dropped.
const MAX_EXTENSIONS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub traffic_class: u8,
    pub flow_label: u32,
    /// The payload length: everything after the fixed header.
    pub payload_len: usize,
    pub hop_limit: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    /// The upper-layer protocol, past every extension header.
    pub protocol: u8,
    /// Where the upper-layer header starts, from the start of the packet.
    pub upper_offset: usize,
    /// A Fragment header that does not hold the whole packet: an offset or
    /// the more-fragments flag.
    pub fragmented: bool,
}

impl Header {
    /// Parses the fixed header at the front of `bytes`, which holds the
    /// headers to walk, and skips the extension headers. The packet has
    /// `available` bytes in all.
    pub fn parse(bytes: &[u8], available: usize) -> Result<Header> {
        if bytes.len() < HEADER {
            return Err(Malformed::Truncated);
        }
        if bytes[0] >> 4 != 6 {
            return Err(Malformed::BadField);
        }
        let payload_len = usize::from(be16(bytes, 4));
        if available < HEADER + payload_len {
            return Err(Malformed::Truncated);
        }
        let end = HEADER + payload_len;
        let mut next = bytes[6];
        let mut at = HEADER;
        let mut fragmented = false;
        for index in 0..=MAX_EXTENSIONS {
            let length = match next {
                protocol::HOP_BY_HOP if index != 0 => return Err(Malformed::BadField),
                protocol::HOP_BY_HOP | protocol::ROUTING | protocol::DEST_OPTIONS => {
                    let header = bytes.get(at..at + 2).ok_or(Malformed::Truncated)?;
                    (usize::from(header[1]) + 1) * 8
                }
                protocol::AUTH => {
                    let header = bytes.get(at..at + 2).ok_or(Malformed::Truncated)?;
                    (usize::from(header[1]) + 2) * 4
                }
                protocol::FRAGMENT => {
                    let header = bytes.get(at..at + 8).ok_or(Malformed::Truncated)?;
                    let field = be16(header, 2);
                    // An atomic fragment, offset 0 without more fragments,
                    // is the whole packet.
                    fragmented |= field & 0xfff9 != 0;
                    8
                }
                _ => break,
            };
            if index == MAX_EXTENSIONS {
                return Err(Malformed::BadField);
            }
            if at + length > end || at + length > bytes.len() {
                return Err(Malformed::Truncated);
            }
            next = bytes[at];
            at += length;
        }
        Ok(Header {
            traffic_class: (bytes[0] << 4) | (bytes[1] >> 4),
            flow_label: u32::from_be_bytes([0, bytes[1] & 0xf, bytes[2], bytes[3]]),
            payload_len,
            hop_limit: bytes[7],
            src: Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).expect("16 bytes")),
            dst: Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).expect("16 bytes")),
            protocol: next,
            upper_offset: at,
            fragmented,
        })
    }

    /// Writes a fixed header without extension headers.
    pub fn emit(&self, out: &mut [u8]) {
        let word =
            (6u32 << 28) | (u32::from(self.traffic_class) << 20) | (self.flow_label & 0xfffff);
        out[0..4].copy_from_slice(&word.to_be_bytes());
        out[4..6].copy_from_slice(&(self.payload_len as u16).to_be_bytes());
        out[6] = self.protocol;
        out[7] = self.hop_limit;
        out[8..24].copy_from_slice(&self.src.octets());
        out[24..40].copy_from_slice(&self.dst.octets());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn packet(next: u8, extensions: &[&[u8]], upper: usize) -> Vec<u8> {
        let mut bytes = alloc::vec![0u8; HEADER];
        let payload: usize = extensions.iter().map(|e| e.len()).sum::<usize>() + upper;
        Header {
            traffic_class: 0,
            flow_label: 5,
            payload_len: payload,
            hop_limit: 64,
            src: Ipv6Addr::LOCALHOST,
            dst: Ipv6Addr::LOCALHOST,
            protocol: next,
            upper_offset: HEADER,
            fragmented: false,
        }
        .emit(&mut bytes);
        for extension in extensions {
            bytes.extend_from_slice(extension);
        }
        bytes.resize(HEADER + payload, 0);
        bytes
    }

    #[test]
    fn skips_extension_headers() {
        let hop = [protocol::DEST_OPTIONS, 0, 1, 4, 0, 0, 0, 0];
        let dest = [
            protocol::FRAGMENT,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let frag = [protocol::TCP, 0, 0, 0, 0, 0, 0, 1];
        let bytes = packet(protocol::HOP_BY_HOP, &[&hop, &dest, &frag], 20);
        let header = Header::parse(&bytes, bytes.len()).unwrap();
        assert_eq!(header.protocol, protocol::TCP);
        assert_eq!(header.upper_offset, HEADER + 8 + 16 + 8);
        assert!(!header.fragmented);
    }

    #[test]
    fn rejects_bad_chains() {
        // Hop-by-hop after another header.
        let dest = [protocol::HOP_BY_HOP, 0, 0, 0, 0, 0, 0, 0];
        let hop = [protocol::TCP, 0, 0, 0, 0, 0, 0, 0];
        let bytes = packet(protocol::DEST_OPTIONS, &[&dest, &hop], 0);
        assert_eq!(Header::parse(&bytes, bytes.len()), Err(Malformed::BadField));
        // An extension header longer than the payload.
        let long = [protocol::TCP, 4, 0, 0, 0, 0, 0, 0];
        let bytes = packet(protocol::DEST_OPTIONS, &[&long], 0);
        assert_eq!(
            Header::parse(&bytes, bytes.len()),
            Err(Malformed::Truncated)
        );
        // A chain longer than the limit.
        let link = [protocol::DEST_OPTIONS, 0, 0, 0, 0, 0, 0, 0];
        let chain: Vec<&[u8]> = (0..12).map(|_| &link[..]).collect();
        let bytes = packet(protocol::DEST_OPTIONS, &chain, 0);
        assert_eq!(Header::parse(&bytes, bytes.len()), Err(Malformed::BadField));
        // A fragment that is not the whole packet.
        let frag = [protocol::UDP, 0, 0, 8, 0, 0, 0, 1];
        let bytes = packet(protocol::FRAGMENT, &[&frag], 8);
        assert!(Header::parse(&bytes, bytes.len()).unwrap().fragmented);
        // A payload length past the packet.
        let bytes = packet(protocol::TCP, &[], 20);
        assert_eq!(
            Header::parse(&bytes, bytes.len() - 1),
            Err(Malformed::Truncated)
        );
    }
}
