//! What tells the packets of one direction of a connection from all others.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use net::{
    hash::Secret,
    wire::{icmp, protocol},
};

/// An address, IPv4 or IPv6 as [`Tuple::v6`] says, as a number.
pub type Address = u128;

pub fn address(address: IpAddr) -> Address {
    match address {
        IpAddr::V4(v4) => u128::from(v4.to_bits()),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

pub fn ip(address: Address, v6: bool) -> IpAddr {
    if v6 {
        Ipv6Addr::from_bits(address).into()
    } else {
        Ipv4Addr::from_bits(address as u32).into()
    }
}

/// The ends of one direction. For ICMP the source port is the identifier of
/// an echo, and the other one its type and code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tuple {
    pub src: Address,
    pub dst: Address,
    pub sport: u16,
    pub dport: u16,
    pub protocol: u8,
    pub v6: bool,
}

impl Tuple {
    /// The tuple of a packet with `upper` behind its IP header; nothing when
    /// the header is cut short.
    pub fn read(src: IpAddr, dst: IpAddr, protocol: u8, upper: &[u8]) -> Option<Tuple> {
        let pair = |at: usize| Some(u16::from_be_bytes([*upper.get(at)?, *upper.get(at + 1)?]));
        let (sport, dport) = match protocol {
            protocol::TCP | protocol::UDP | SCTP | DCCP | UDP_LITE => (pair(0)?, pair(2)?),
            protocol::ICMP | protocol::ICMPV6 => (pair(4)?, pair(0)?),
            _ => (0, 0),
        };
        Some(Tuple {
            src: address(src),
            dst: address(dst),
            sport,
            dport,
            protocol,
            v6: src.is_ipv6(),
        })
    }

    /// The tuple of the answers; nothing for a message of ICMP that has
    /// none.
    pub fn invert(&self) -> Option<Tuple> {
        let (sport, dport) = match self.protocol {
            protocol::ICMP | protocol::ICMPV6 => {
                let [kind, code] = self.dport.to_be_bytes();
                let answer = answer(kind, self.protocol == protocol::ICMPV6)?;
                (self.sport, u16::from_be_bytes([answer, code]))
            }
            _ => (self.dport, self.sport),
        };
        Some(Tuple {
            src: self.dst,
            dst: self.src,
            sport,
            dport,
            ..*self
        })
    }

    pub fn is_icmp(&self) -> bool {
        matches!(self.protocol, protocol::ICMP | protocol::ICMPV6)
    }

    /// Whether its ports are numbers that a translation may choose.
    pub fn has_ports(&self) -> bool {
        matches!(
            self.protocol,
            protocol::TCP
                | protocol::UDP
                | SCTP
                | DCCP
                | UDP_LITE
                | protocol::ICMP
                | protocol::ICMPV6
        )
    }

    /// The hash of its packets in the zone with the number `zone`.
    #[inline]
    pub fn hash(&self, zone: u16, secret: &Secret) -> u64 {
        let ports = u64::from(self.sport) << 48
            | u64::from(self.dport) << 32
            | u64::from(zone) << 16
            | u64::from(self.protocol) << 1
            | u64::from(self.v6);
        if self.v6 {
            let half = |value: u128| [value as u64, (value >> 64) as u64];
            let ([a, b], [c, d]) = (half(self.src), half(self.dst));
            secret.hash(&[a, b, c, d, ports])
        } else {
            secret.hash(&[(self.src as u64) << 32 | self.dst as u64, ports])
        }
    }
}

pub const SCTP: u8 = 132;
pub const DCCP: u8 = 33;
pub const UDP_LITE: u8 = 136;
pub const GRE: u8 = 47;

/// The type of the message that answers one of type `kind`, or that such a
/// one answers.
fn answer(kind: u8, v6: bool) -> Option<u8> {
    const TIMESTAMP: u8 = 13;
    const TIMESTAMP_REPLY: u8 = 14;
    const INFORMATION: u8 = 15;
    const INFORMATION_REPLY: u8 = 16;
    const MASK: u8 = 17;
    const MASK_REPLY: u8 = 18;
    /// Node information queries of RFC 4620.
    const NODE: u8 = 139;
    const NODE_REPLY: u8 = 140;
    Some(if v6 {
        match kind {
            icmp::v6::ECHO_REQUEST => icmp::v6::ECHO_REPLY,
            icmp::v6::ECHO_REPLY => icmp::v6::ECHO_REQUEST,
            NODE => NODE_REPLY,
            NODE_REPLY => NODE,
            _ => return None,
        }
    } else {
        match kind {
            icmp::v4::ECHO_REQUEST => icmp::v4::ECHO_REPLY,
            icmp::v4::ECHO_REPLY => icmp::v4::ECHO_REQUEST,
            TIMESTAMP => TIMESTAMP_REPLY,
            TIMESTAMP_REPLY => TIMESTAMP,
            INFORMATION => INFORMATION_REPLY,
            INFORMATION_REPLY => INFORMATION,
            MASK => MASK_REPLY,
            MASK_REPLY => MASK,
            _ => return None,
        }
    })
}

/// Whether a message of ICMP of type `kind` asks for something, and so may
/// begin a connection.
pub fn asks(kind: u8, v6: bool) -> bool {
    match v6 {
        true => matches!(kind, icmp::v6::ECHO_REQUEST | 139),
        false => matches!(kind, icmp::v4::ECHO_REQUEST | 13 | 15 | 17),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_comes_back() {
        let upper = [0x12, 0x34, 0, 80];
        let (a, b) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let tuple = Tuple::read(a, b, protocol::TCP, &upper).unwrap();
        assert_eq!((tuple.sport, tuple.dport), (0x1234, 80));
        let back = tuple.invert().unwrap();
        assert_eq!((back.sport, back.dport), (80, 0x1234));
        assert_eq!(ip(back.src, false), b);
        assert_eq!(back.invert(), Some(tuple));

        let echo = [8, 0, 0, 0, 0, 7, 0, 1];
        let tuple = Tuple::read(a, b, protocol::ICMP, &echo).unwrap();
        let back = Tuple::read(b, a, protocol::ICMP, &[0, 0, 0, 0, 0, 7, 0, 1]);
        assert_eq!(tuple.invert(), back);
        assert!(asks(8, false) && !asks(0, false));
        let error = Tuple::read(a, b, protocol::ICMP, &[3, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(error.invert(), None);
        assert_eq!(Tuple::read(a, b, protocol::UDP, &[1, 2, 3]), None);
    }
}
