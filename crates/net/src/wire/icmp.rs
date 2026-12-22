//! ICMP of RFC 792 and ICMPv6 of RFC 4443: the echo messages and the
//! errors the stack sends and acts on.

use super::{be16, Malformed, Result};

pub const HEADER: usize = 8;

pub mod v4 {
    pub const ECHO_REPLY: u8 = 0;
    pub const DEST_UNREACHABLE: u8 = 3;
    pub const REDIRECT: u8 = 5;
    pub const ECHO_REQUEST: u8 = 8;
    pub const TIME_EXCEEDED: u8 = 11;
    pub const PARAMETER_PROBLEM: u8 = 12;

    // The codes of a destination that is unreachable.
    pub const NET_UNREACHABLE: u8 = 0;
    pub const HOST_UNREACHABLE: u8 = 1;
    pub const PROTOCOL_UNREACHABLE: u8 = 2;
    pub const PORT_UNREACHABLE: u8 = 3;
    pub const FRAGMENTATION_NEEDED: u8 = 4;
    pub const SOURCE_ROUTE_FAILED: u8 = 5;
    pub const NET_UNKNOWN: u8 = 6;
    pub const HOST_UNKNOWN: u8 = 7;
    pub const HOST_ISOLATED: u8 = 8;
    pub const PROHIBITED: u8 = 13;

    /// The code of a time exceeded for the fragments of a datagram.
    pub const REASSEMBLY: u8 = 1;

    /// The code of a redirect for one host.
    pub const REDIRECT_HOST: u8 = 1;
}

pub mod v6 {
    pub const DEST_UNREACHABLE: u8 = 1;
    pub const PACKET_TOO_BIG: u8 = 2;
    pub const TIME_EXCEEDED: u8 = 3;
    pub const PARAMETER_PROBLEM: u8 = 4;
    pub const ECHO_REQUEST: u8 = 128;
    pub const ECHO_REPLY: u8 = 129;

    // The codes of a destination that is unreachable.
    pub const NO_ROUTE: u8 = 0;
    pub const PROHIBITED: u8 = 1;
    pub const BEYOND_SCOPE: u8 = 2;
    pub const ADDRESS_UNREACHABLE: u8 = 3;
    pub const PORT_UNREACHABLE: u8 = 4;

    /// The code of a parameter problem about a protocol nobody has.
    pub const UNKNOWN_NEXT_HEADER: u8 = 1;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kind: u8,
    pub code: u8,
    pub checksum: u16,
    /// The four bytes after the checksum: identifier and sequence of an
    /// echo, unused or a pointer in an error.
    pub rest: [u8; 4],
}

impl Header {
    pub fn parse(bytes: &[u8]) -> Result<Header> {
        if bytes.len() < HEADER {
            return Err(Malformed::Truncated);
        }
        Ok(Header {
            kind: bytes[0],
            code: bytes[1],
            checksum: be16(bytes, 2),
            rest: bytes[4..8].try_into().expect("4 bytes"),
        })
    }

    pub fn emit(&self, out: &mut [u8]) {
        out[0] = self.kind;
        out[1] = self.code;
        out[2..4].copy_from_slice(&self.checksum.to_be_bytes());
        out[4..8].copy_from_slice(&self.rest);
    }

    pub fn is_error(&self, v6: bool) -> bool {
        if v6 {
            self.kind < 128
        } else {
            matches!(
                self.kind,
                v4::DEST_UNREACHABLE | v4::REDIRECT | v4::TIME_EXCEEDED | v4::PARAMETER_PROBLEM
            )
        }
    }
}
