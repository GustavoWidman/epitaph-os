//! ARP of RFC 826, for IPv4 over Ethernet only.

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use super::{
    be16,
    ethernet::{self, ethertype, Mac},
    Malformed, Result,
};

/// The message's length; an Ethernet frame pads it.
pub const LEN: usize = 28;

const HTYPE_ETHERNET: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Request = 1,
    Reply = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub operation: Operation,
    pub sender_mac: Mac,
    /// Zero in a probe, RFC 5227: the sender has no address yet.
    pub sender_ip: Ipv4Addr,
    /// Zero in a request.
    pub target_mac: Mac,
    pub target_ip: Ipv4Addr,
}

impl Message {
    /// Parses the message at the front of an ARP frame's payload; padding
    /// after it is ignored. Anything but Ethernet and IPv4 is malformed,
    /// as are sender MACs no station owns and addresses that never appear
    /// on a link: multicast, limited broadcast and loopback.
    pub fn parse(bytes: &[u8]) -> Result<Message> {
        if bytes.len() < LEN {
            return Err(Malformed::Truncated);
        }
        if be16(bytes, 0) != HTYPE_ETHERNET
            || be16(bytes, 2) != ethertype::IPV4
            || bytes[4] != 6
            || bytes[5] != 4
        {
            return Err(Malformed::BadField);
        }
        let operation = match be16(bytes, 6) {
            1 => Operation::Request,
            2 => Operation::Reply,
            _ => return Err(Malformed::BadField),
        };
        let ip = |at: usize| Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[at..at + 4]).expect("4"));
        let message = Message {
            operation,
            sender_mac: Mac::from_slice(&bytes[8..14]),
            sender_ip: ip(14),
            target_mac: Mac::from_slice(&bytes[18..24]),
            target_ip: ip(24),
        };
        let off_link = |ip: Ipv4Addr| ip.is_multicast() || ip.is_broadcast() || ip.is_loopback();
        if !message.sender_mac.is_unicast()
            || off_link(message.sender_ip)
            || off_link(message.target_ip)
        {
            return Err(Malformed::BadField);
        }
        Ok(message)
    }

    pub fn emit(&self, out: &mut [u8]) {
        out[0..2].copy_from_slice(&HTYPE_ETHERNET.to_be_bytes());
        out[2..4].copy_from_slice(&ethertype::IPV4.to_be_bytes());
        out[4] = 6;
        out[5] = 4;
        out[6..8].copy_from_slice(&(self.operation as u16).to_be_bytes());
        out[8..14].copy_from_slice(&self.sender_mac.0);
        out[14..18].copy_from_slice(&self.sender_ip.octets());
        out[18..24].copy_from_slice(&self.target_mac.0);
        out[24..28].copy_from_slice(&self.target_ip.octets());
    }

    /// A request for `target`'s MAC.
    pub fn request(sender_mac: Mac, sender_ip: Ipv4Addr, target: Ipv4Addr) -> Message {
        Message {
            operation: Operation::Request,
            sender_mac,
            sender_ip,
            target_mac: Mac::ZERO,
            target_ip: target,
        }
    }

    /// The reply this station, `mac`, gives to `request`.
    pub fn reply_to(request: &Message, mac: Mac) -> Message {
        Message {
            operation: Operation::Reply,
            sender_mac: mac,
            sender_ip: request.target_ip,
            target_mac: request.sender_mac,
            target_ip: request.sender_ip,
        }
    }

    /// The gratuitous ARP that announces `ip` at `mac`: a request with
    /// itself as the target, as Linux sends when an address comes up.
    pub fn gratuitous(mac: Mac, ip: Ipv4Addr) -> Message {
        Message::request(mac, ip, ip)
    }

    /// Whether the sender announces its own address rather than asking or
    /// answering.
    pub fn is_gratuitous(&self) -> bool {
        self.sender_ip == self.target_ip
    }

    /// The whole Ethernet frame to `dst`, padded.
    pub fn frame(&self, dst: Mac) -> Vec<u8> {
        let mut body = [0u8; LEN];
        self.emit(&mut body);
        let header = ethernet::Header {
            dst,
            src: self.sender_mac,
            ethertype: ethertype::ARP,
        };
        ethernet::frame(&header, &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Mac = Mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    const GATEWAY: Mac = Mac([0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]);

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 2, last)
    }

    #[test]
    fn request_and_reply_round_trip() {
        let request = Message::request(HOST, ip(15), ip(2));
        let frame = request.frame(Mac::BROADCAST);
        assert_eq!(frame.len(), ethernet::MIN_FRAME);
        let header = ethernet::Header::parse(&frame).unwrap();
        assert_eq!((header.dst, header.src), (Mac::BROADCAST, HOST));
        assert_eq!(header.ethertype, ethertype::ARP);
        let parsed = Message::parse(&frame[ethernet::HEADER..]).unwrap();
        assert_eq!(parsed, request);
        assert!(!parsed.is_gratuitous());

        let reply = Message::reply_to(&parsed, GATEWAY);
        let mut bytes = [0u8; LEN];
        reply.emit(&mut bytes);
        let parsed = Message::parse(&bytes).unwrap();
        assert_eq!(parsed.operation, Operation::Reply);
        assert_eq!((parsed.sender_mac, parsed.sender_ip), (GATEWAY, ip(2)));
        assert_eq!((parsed.target_mac, parsed.target_ip), (HOST, ip(15)));
    }

    #[test]
    fn gratuitous_announces_itself() {
        let announce = Message::gratuitous(HOST, ip(15));
        assert_eq!(announce.operation, Operation::Request);
        assert_eq!(announce.target_ip, ip(15));
        assert_eq!(announce.target_mac, Mac::ZERO);
        assert!(announce.is_gratuitous());
    }

    #[test]
    fn other_shapes_are_malformed() {
        let mut good = [0u8; LEN];
        Message::request(HOST, ip(15), ip(2)).emit(&mut good);
        assert_eq!(Message::parse(&good[..LEN - 1]), Err(Malformed::Truncated));
        for (at, value) in [(1, 6), (2, 0x86), (4, 16), (5, 16), (7, 3), (7, 0)] {
            let mut bytes = good;
            bytes[at] = value;
            assert_eq!(Message::parse(&bytes), Err(Malformed::BadField), "{at}");
        }
    }

    #[test]
    fn absurd_addresses_are_malformed() {
        let cases = [
            Message::request(Mac::BROADCAST, ip(15), ip(2)),
            Message::request(Mac([1, 0, 0x5e, 0, 0, 1]), ip(15), ip(2)),
            Message::request(Mac::ZERO, ip(15), ip(2)),
            Message::request(HOST, Ipv4Addr::new(224, 0, 0, 1), ip(2)),
            Message::request(HOST, Ipv4Addr::BROADCAST, ip(2)),
            Message::request(HOST, Ipv4Addr::LOCALHOST, ip(2)),
            Message::request(HOST, ip(15), Ipv4Addr::new(239, 1, 1, 1)),
        ];
        for message in cases {
            let mut bytes = [0u8; LEN];
            message.emit(&mut bytes);
            assert_eq!(
                Message::parse(&bytes),
                Err(Malformed::BadField),
                "{message:?}"
            );
        }
        // A probe, with no sender address yet, is well formed.
        let mut bytes = [0u8; LEN];
        Message::request(HOST, Ipv4Addr::UNSPECIFIED, ip(15)).emit(&mut bytes);
        assert!(Message::parse(&bytes).is_ok());
    }
}
