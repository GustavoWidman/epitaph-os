//! The UDP header of RFC 768.

use super::{be16, Malformed, Result};

pub const HEADER: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub src_port: u16,
    pub dst_port: u16,
    /// The datagram's length, header included.
    pub length: usize,
    pub checksum: u16,
}

impl Header {
    /// Parses the header of a datagram that IP says is `available` bytes.
    pub fn parse(bytes: &[u8], available: usize) -> Result<Header> {
        if bytes.len() < HEADER || available < HEADER {
            return Err(Malformed::Truncated);
        }
        let length = usize::from(be16(bytes, 4));
        if length < HEADER {
            return Err(Malformed::BadField);
        }
        if length > available {
            return Err(Malformed::Truncated);
        }
        Ok(Header {
            src_port: be16(bytes, 0),
            dst_port: be16(bytes, 2),
            length,
            checksum: be16(bytes, 6),
        })
    }

    /// Writes the header with the checksum field as given.
    pub fn emit(&self, out: &mut [u8]) {
        out[0..2].copy_from_slice(&self.src_port.to_be_bytes());
        out[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
        out[4..6].copy_from_slice(&(self.length as u16).to_be_bytes());
        out[6..8].copy_from_slice(&self.checksum.to_be_bytes());
    }
}
