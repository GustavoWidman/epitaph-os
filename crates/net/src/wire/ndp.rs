//! Neighbor Discovery of RFC 4861 over Ethernet: router and neighbor
//! solicitations and advertisements with the options address resolution
//! and autoconfiguration use, validated as section 6.1 and 7.1 say.

use alloc::vec::Vec;
use core::net::{IpAddr, Ipv6Addr};

use super::{be16, be32, ethernet::Mac, Malformed, Result};
use crate::{
    bytes::{Bytes, Packet, Payload},
    ip::{self, Route},
    route::Preference,
};

pub const ROUTER_SOLICITATION: u8 = 133;
pub const ROUTER_ADVERTISEMENT: u8 = 134;
pub const NEIGHBOR_SOLICITATION: u8 = 135;
pub const NEIGHBOR_ADVERTISEMENT: u8 = 136;
pub const REDIRECT: u8 = 137;

/// The hop limit every Neighbor Discovery message carries, which proves it
/// was not forwarded.
pub const HOP_LIMIT: u8 = 255;

pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);

const SOURCE_LINK_ADDRESS: u8 = 1;
const TARGET_LINK_ADDRESS: u8 = 2;
const PREFIX_INFORMATION: u8 = 3;
const REDIRECTED_HEADER: u8 = 4;
const MTU: u8 = 5;
const NONCE: u8 = 14;

/// RFC 7527 uses a six-byte nonce for each run of DAD.
pub type Nonce = [u8; 6];

/// The solicited-node multicast group of `address`, RFC 4291 section
/// 2.7.1: ff02::1:ff and its low 24 bits.
pub fn solicited_node(address: Ipv6Addr) -> Ipv6Addr {
    let o = address.octets();
    let mut group = [0u8; 16];
    group[..2].copy_from_slice(&[0xff, 0x02]);
    group[11..13].copy_from_slice(&[0x01, 0xff]);
    group[13..].copy_from_slice(&o[13..]);
    Ipv6Addr::from(group)
}

fn is_link_local(address: Ipv6Addr) -> bool {
    address.segments()[0] & 0xffc0 == 0xfe80
}

/// A prefix information option, RFC 4861 section 4.6.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub prefix: Ipv6Addr,
    pub len: u8,
    /// The prefix is on this link.
    pub on_link: bool,
    /// Addresses may be formed in it, RFC 4862.
    pub autonomous: bool,
    /// Lifetimes in seconds; all ones is forever.
    pub valid: u32,
    pub preferred: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterAdvert {
    /// The hop limit to use; zero leaves it as it is.
    pub hop_limit: u8,
    /// Addresses come from DHCPv6.
    pub managed: bool,
    /// Other configuration comes from DHCPv6.
    pub other: bool,
    pub preference: Preference,
    /// How long the router is a default router, in seconds; zero is not.
    pub lifetime: u16,
    /// Milliseconds; zero leaves them as they are.
    pub reachable_time: u32,
    pub retrans_timer: u32,
    pub source: Option<Mac>,
    pub mtu: Option<u32>,
    pub prefixes: Vec<Prefix>,
}

/// The flags of a neighbor advertisement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdvertFlags {
    /// The sender is a router.
    pub router: bool,
    /// The advertisement answers a solicitation.
    pub solicited: bool,
    /// The address replaces a cached one.
    pub override_: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    RouterSolicitation {
        source: Option<Mac>,
    },
    RouterAdvertisement(RouterAdvert),
    NeighborSolicitation {
        target: Ipv6Addr,
        source: Option<Mac>,
    },
    NeighborAdvertisement {
        flags: AdvertFlags,
        target: Ipv6Addr,
        target_mac: Option<Mac>,
    },
}

/// The options a message may carry, the first of each kind kept.
#[derive(Default)]
struct Options {
    nonce: Option<Nonce>,
    source: Option<Mac>,
    target: Option<Mac>,
    mtu: Option<u32>,
    prefixes: Vec<Prefix>,
}

impl Options {
    fn parse(mut bytes: &[u8]) -> Result<Options> {
        let mut options = Options::default();
        while !bytes.is_empty() {
            if bytes.len() < 2 {
                return Err(Malformed::Truncated);
            }
            let length = usize::from(bytes[1]) * 8;
            if length == 0 {
                return Err(Malformed::BadField);
            }
            let option = bytes.get(..length).ok_or(Malformed::Truncated)?;
            match option[0] {
                SOURCE_LINK_ADDRESS | TARGET_LINK_ADDRESS => {
                    let mac = Mac::from_slice(&option[2..]);
                    if length != 8 || !mac.is_unicast() {
                        return Err(Malformed::BadField);
                    }
                    let slot = if option[0] == SOURCE_LINK_ADDRESS {
                        &mut options.source
                    } else {
                        &mut options.target
                    };
                    slot.get_or_insert(mac);
                }
                NONCE if length == 8 => {
                    options
                        .nonce
                        .get_or_insert(option[2..].try_into().expect("six bytes"));
                }
                MTU if length == 8 => {
                    options.mtu.get_or_insert(be32(option, 4));
                }
                // A prefix option of another length or an impossible
                // prefix length is skipped, as Linux does.
                PREFIX_INFORMATION if length == 32 && option[2] <= 128 => {
                    options.prefixes.push(Prefix {
                        len: option[2],
                        on_link: option[3] & 0x80 != 0,
                        autonomous: option[3] & 0x40 != 0,
                        valid: be32(option, 4),
                        preferred: be32(option, 8),
                        prefix: Ipv6Addr::from(<[u8; 16]>::try_from(&option[16..32]).expect("16")),
                    });
                }
                _ => {}
            }
            bytes = &bytes[length..];
        }
        Ok(options)
    }
}

impl Message {
    /// Parses the ICMPv6 message `bytes`, whose checksum the caller
    /// checked, from the IPv6 packet from `src` to `dst` with `hop_limit`.
    pub fn parse(bytes: &[u8], src: Ipv6Addr, dst: Ipv6Addr, hop_limit: u8) -> Result<Message> {
        Self::parse_with_nonce(bytes, src, dst, hop_limit).map(|(message, _)| message)
    }

    /// Like [Self::parse], also returning the nonce if present.
    pub fn parse_with_nonce(
        bytes: &[u8],
        src: Ipv6Addr,
        dst: Ipv6Addr,
        hop_limit: u8,
    ) -> Result<(Message, Option<Nonce>)> {
        if bytes.len() < 8 {
            return Err(Malformed::Truncated);
        }
        if hop_limit != HOP_LIMIT || bytes[1] != 0 || src.is_multicast() {
            return Err(Malformed::BadField);
        }
        let kind = bytes[0];
        let body = match kind {
            ROUTER_SOLICITATION => 8,
            ROUTER_ADVERTISEMENT => 16,
            NEIGHBOR_SOLICITATION | NEIGHBOR_ADVERTISEMENT => 24,
            _ => return Err(Malformed::BadField),
        };
        if bytes.len() < body {
            return Err(Malformed::Truncated);
        }
        let options = Options::parse(&bytes[body..])?;
        let unspecified = src.is_unspecified();
        let target = || Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).expect("16"));
        let message = match kind {
            ROUTER_SOLICITATION => {
                if unspecified && options.source.is_some() {
                    return Err(Malformed::BadField);
                }
                Message::RouterSolicitation {
                    source: options.source,
                }
            }
            ROUTER_ADVERTISEMENT => {
                if !is_link_local(src) {
                    return Err(Malformed::BadField);
                }
                Message::RouterAdvertisement(RouterAdvert {
                    hop_limit: bytes[4],
                    managed: bytes[5] & 0x80 != 0,
                    other: bytes[5] & 0x40 != 0,
                    preference: Preference::from_value(bytes[5] >> 3 & 0x3),
                    lifetime: be16(bytes, 6),
                    reachable_time: be32(bytes, 8),
                    retrans_timer: be32(bytes, 12),
                    source: options.source,
                    mtu: options.mtu,
                    prefixes: options.prefixes,
                })
            }
            NEIGHBOR_SOLICITATION => {
                let target = target();
                if target.is_multicast() {
                    return Err(Malformed::BadField);
                }
                if unspecified && (dst != solicited_node(target) || options.source.is_some()) {
                    return Err(Malformed::BadField);
                }
                Message::NeighborSolicitation {
                    target,
                    source: options.source,
                }
            }
            _ => {
                let target = target();
                let flags = AdvertFlags {
                    router: bytes[4] & 0x80 != 0,
                    solicited: bytes[4] & 0x40 != 0,
                    override_: bytes[4] & 0x20 != 0,
                };
                if target.is_multicast() || (dst.is_multicast() && flags.solicited) {
                    return Err(Malformed::BadField);
                }
                Message::NeighborAdvertisement {
                    flags,
                    target,
                    target_mac: options.target,
                }
            }
        };
        Ok((message, options.nonce))
    }

    /// The ICMPv6 message with a zero checksum.
    pub fn emit(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        let link_option = |out: &mut Vec<u8>, kind: u8, mac: Option<Mac>| {
            if let Some(mac) = mac {
                out.extend_from_slice(&[kind, 1]);
                out.extend_from_slice(&mac.0);
            }
        };
        match self {
            Message::RouterSolicitation { source } => {
                out.extend_from_slice(&[ROUTER_SOLICITATION, 0, 0, 0, 0, 0, 0, 0]);
                link_option(&mut out, SOURCE_LINK_ADDRESS, *source);
            }
            Message::RouterAdvertisement(advert) => {
                let flags = (u8::from(advert.managed) << 7)
                    | (u8::from(advert.other) << 6)
                    | (advert.preference.value() << 3);
                out.extend_from_slice(&[ROUTER_ADVERTISEMENT, 0, 0, 0, advert.hop_limit, flags]);
                out.extend_from_slice(&advert.lifetime.to_be_bytes());
                out.extend_from_slice(&advert.reachable_time.to_be_bytes());
                out.extend_from_slice(&advert.retrans_timer.to_be_bytes());
                link_option(&mut out, SOURCE_LINK_ADDRESS, advert.source);
                if let Some(mtu) = advert.mtu {
                    out.extend_from_slice(&[MTU, 1, 0, 0]);
                    out.extend_from_slice(&mtu.to_be_bytes());
                }
                for prefix in &advert.prefixes {
                    let flags =
                        (u8::from(prefix.on_link) << 7) | (u8::from(prefix.autonomous) << 6);
                    out.extend_from_slice(&[PREFIX_INFORMATION, 4, prefix.len, flags]);
                    out.extend_from_slice(&prefix.valid.to_be_bytes());
                    out.extend_from_slice(&prefix.preferred.to_be_bytes());
                    out.extend_from_slice(&[0; 4]);
                    out.extend_from_slice(&prefix.prefix.octets());
                }
            }
            Message::NeighborSolicitation { target, source } => {
                out.extend_from_slice(&[NEIGHBOR_SOLICITATION, 0, 0, 0, 0, 0, 0, 0]);
                out.extend_from_slice(&target.octets());
                link_option(&mut out, SOURCE_LINK_ADDRESS, *source);
            }
            Message::NeighborAdvertisement {
                flags,
                target,
                target_mac,
            } => {
                let bits = (u8::from(flags.router) << 7)
                    | (u8::from(flags.solicited) << 6)
                    | (u8::from(flags.override_) << 5);
                out.extend_from_slice(&[NEIGHBOR_ADVERTISEMENT, 0, 0, 0, bits, 0, 0, 0]);
                out.extend_from_slice(&target.octets());
                link_option(&mut out, TARGET_LINK_ADDRESS, *target_mac);
            }
        }
        out
    }

    /// The IPv6 packet carrying the message, with its hop limit and
    /// checksum.
    pub fn packet(&self, src: Ipv6Addr, dst: Ipv6Addr) -> Packet {
        carry(&self.emit(), src, dst)
    }
}

/// A probe from the unspecified address, with no link-layer address.
pub fn dad_probe(target: Ipv6Addr, nonce: Option<Nonce>) -> Packet {
    let mut bytes = Message::NeighborSolicitation {
        target,
        source: None,
    }
    .emit();
    if let Some(nonce) = nonce {
        bytes.extend_from_slice(&[NONCE, 1]);
        bytes.extend_from_slice(&nonce);
    }
    carry(&bytes, Ipv6Addr::UNSPECIFIED, solicited_node(target))
}

/// A neighbor solicitation for `target` from `src`, to its solicited-node
/// group, or to `unicast` when probing a known neighbor. A source without
/// an address yet, during duplicate address detection, sends no MAC.
pub fn solicitation(
    src: Ipv6Addr,
    mac: Mac,
    target: Ipv6Addr,
    unicast: Option<Ipv6Addr>,
) -> Packet {
    let source = (!src.is_unspecified()).then_some(mac);
    let dst = unicast.unwrap_or_else(|| solicited_node(target));
    Message::NeighborSolicitation { target, source }.packet(src, dst)
}

/// The message by which the router `src` tells `dst`, the sender of
/// `packet`, that `target` is nearer to `destination`, or is it, and the MAC
/// of `target` if it knows that. It quotes what fits into the least MTU.
pub fn redirect(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    target: Ipv6Addr,
    destination: Ipv6Addr,
    mac: Option<Mac>,
    packet: &[u8],
) -> Packet {
    let mut out = alloc::vec![REDIRECT, 0, 0, 0, 0, 0, 0, 0];
    out.extend_from_slice(&target.octets());
    out.extend_from_slice(&destination.octets());
    if let Some(mac) = mac {
        out.extend_from_slice(&[TARGET_LINK_ADDRESS, 1]);
        out.extend_from_slice(&mac.0);
    }
    let room = super::ipv6::MIN_MTU - super::ipv6::HEADER - out.len() - 8;
    let quote = &packet[..packet.len().min(room) / 8 * 8];
    out.extend_from_slice(&[REDIRECTED_HEADER, (quote.len() / 8 + 1) as u8]);
    out.extend_from_slice(&[0; 6]);
    out.extend_from_slice(quote);
    carry(&out, src, dst)
}

/// The IPv6 packet of the message `bytes`, with its hop limit and checksum.
fn carry(bytes: &[u8], src: Ipv6Addr, dst: Ipv6Addr) -> Packet {
    let route = Route {
        src: IpAddr::V6(src),
        dst: IpAddr::V6(dst),
        ttl: HOP_LIMIT,
        tos: 0,
        dont_fragment: true,
        offload: false,
    };
    let rest = Payload::from_bytes(Bytes::copy_from(&bytes[8..]));
    ip::build(&route, ip::ICMPV6, &bytes[..8], 2, rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip::Datagram;
    use alloc::vec;

    const HOST: Mac = Mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    const ROUTER: Mac = Mac([0x52, 0x55, 0x0a, 0x00, 0x02, 0x02]);

    fn addr(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    /// Parses a packet as the receive path does: IPv6, the ICMPv6
    /// checksum, then the message.
    fn receive(packet: Packet) -> Result<Message> {
        let wire = packet.to_wire();
        let datagram = ip::parse(Packet::from_wire(Bytes::from_vec(wire))).unwrap();
        parse_datagram(&datagram)
    }

    fn parse_datagram(datagram: &Datagram) -> Result<Message> {
        datagram.icmp()?;
        let (IpAddr::V6(src), IpAddr::V6(dst)) = (datagram.src, datagram.dst) else {
            panic!("not IPv6");
        };
        let bytes = datagram.upper_payload().to_vec();
        Message::parse(&bytes, src, dst, datagram.ttl)
    }

    #[test]
    fn enhanced_dad_probe() {
        let target = addr("2001:db8::1");
        let nonce = [1, 2, 3, 4, 5, 6];
        let wire = dad_probe(target, Some(nonce)).to_wire();
        assert_eq!(&wire[64..], &[14, 1, 1, 2, 3, 4, 5, 6]);
        let parse = |bytes: &[u8]| {
            Message::parse_with_nonce(bytes, Ipv6Addr::UNSPECIFIED, solicited_node(target), 255)
        };
        assert_eq!(parse(&wire[40..]).unwrap().1, Some(nonce));
        assert_eq!(parse(&wire[40..64]).unwrap().1, None);
        assert_eq!(parse(&wire[40..71]), Err(Malformed::Truncated));
        let mut long = wire[40..].to_vec();
        long[25] = 2;
        long.extend([0; 8]);
        assert_eq!(parse(&long).unwrap().1, None);
    }

    #[test]
    fn solicited_node_group() {
        assert_eq!(
            solicited_node(addr("fe80::5054:ff:fe12:3456")),
            addr("ff02::1:ff12:3456")
        );
    }

    #[test]
    fn solicitation_and_advertisement_through_the_wire() {
        let host = addr("fe80::5054:ff:fe12:3456");
        let router = addr("fe80::2");
        let packet = solicitation(host, HOST, router, None);
        let wire = packet.to_wire();
        assert_eq!(wire[7], HOP_LIMIT);
        assert_eq!(&wire[24..40], &solicited_node(router).octets());
        assert_eq!(
            receive(packet),
            Ok(Message::NeighborSolicitation {
                target: router,
                source: Some(HOST),
            })
        );

        let advert = Message::NeighborAdvertisement {
            flags: AdvertFlags {
                router: true,
                solicited: true,
                override_: true,
            },
            target: router,
            target_mac: Some(ROUTER),
        };
        assert_eq!(receive(advert.packet(router, host)), Ok(advert));

        // Duplicate address detection: no source address, no MAC.
        let probe = solicitation(Ipv6Addr::UNSPECIFIED, HOST, host, None);
        assert_eq!(
            receive(probe),
            Ok(Message::NeighborSolicitation {
                target: host,
                source: None,
            })
        );
    }

    #[test]
    fn router_messages_round_trip() {
        let host = addr("fe80::5054:ff:fe12:3456");
        let rs = Message::RouterSolicitation { source: Some(HOST) };
        assert_eq!(receive(rs.packet(host, ALL_ROUTERS)), Ok(rs.clone()));
        // A solicitation from no address carries no MAC.
        assert_eq!(
            Message::parse(&rs.emit(), Ipv6Addr::UNSPECIFIED, ALL_ROUTERS, 255),
            Err(Malformed::BadField)
        );
        let ra = Message::RouterAdvertisement(RouterAdvert {
            hop_limit: 64,
            managed: false,
            other: true,
            preference: Preference::Low,
            lifetime: 1800,
            reachable_time: 0,
            retrans_timer: 0,
            source: Some(ROUTER),
            mtu: Some(1500),
            prefixes: vec![
                Prefix {
                    prefix: addr("fec0::"),
                    len: 64,
                    on_link: true,
                    autonomous: true,
                    valid: 86400,
                    preferred: 14400,
                },
                Prefix {
                    prefix: addr("2001:db8::"),
                    len: 48,
                    on_link: false,
                    autonomous: false,
                    valid: u32::MAX,
                    preferred: u32::MAX,
                },
            ],
        });
        assert_eq!(
            receive(ra.packet(addr("fe80::2"), ALL_NODES)),
            Ok(ra.clone())
        );
        // The value of a preference that means nothing is as if there was none.
        let mut odd = ra.emit();
        odd[5] = 0x10;
        assert!(matches!(
            Message::parse(&odd, addr("fe80::2"), ALL_NODES, 255),
            Ok(Message::RouterAdvertisement(RouterAdvert {
                preference: Preference::Medium,
                ..
            }))
        ));
        // A router advertisement from a global address is refused.
        assert_eq!(
            receive(ra.packet(addr("fec0::2"), ALL_NODES)),
            Err(Malformed::BadField)
        );
    }

    fn ns(target: Ipv6Addr, options: &[u8]) -> Vec<u8> {
        let mut bytes = Message::NeighborSolicitation {
            target,
            source: None,
        }
        .emit();
        bytes.extend_from_slice(options);
        bytes
    }

    #[test]
    fn rfc4861_validation() {
        let host = addr("fe80::1");
        let target = addr("fe80::2");
        let group = solicited_node(target);
        let good = ns(target, &[1, 1, 2, 0, 0, 0, 0, 1]);
        assert!(Message::parse(&good, host, group, 255).is_ok());
        // Forwarded: the hop limit is not 255.
        assert_eq!(
            Message::parse(&good, host, group, 254),
            Err(Malformed::BadField)
        );
        // A nonzero code.
        let mut bytes = good.clone();
        bytes[1] = 1;
        assert_eq!(
            Message::parse(&bytes, host, group, 255),
            Err(Malformed::BadField)
        );
        // Shorter than its fixed part.
        assert_eq!(
            Message::parse(&good[..23], host, group, 255),
            Err(Malformed::Truncated)
        );
        // A zero-length option, and one past the end.
        for (options, error) in [
            (&[1u8, 0, 0, 0, 0, 0, 0, 0][..], Malformed::BadField),
            (&[1, 2, 2, 0, 0, 0, 0, 1], Malformed::Truncated),
            (&[1], Malformed::Truncated),
            // A link-layer option that is not one Ethernet address.
            (
                &[1, 2, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
                Malformed::BadField,
            ),
            (
                &[1, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                Malformed::BadField,
            ),
        ] {
            assert_eq!(
                Message::parse(&ns(target, options), host, group, 255),
                Err(error),
                "{options:?}"
            );
        }
        // A multicast target.
        assert_eq!(
            Message::parse(&ns(ALL_NODES, &[]), host, group, 255),
            Err(Malformed::BadField)
        );
        // From no address: only to the solicited-node group, with no MAC.
        let unspecified = Ipv6Addr::UNSPECIFIED;
        assert!(Message::parse(&ns(target, &[]), unspecified, group, 255).is_ok());
        assert_eq!(
            Message::parse(&ns(target, &[]), unspecified, target, 255),
            Err(Malformed::BadField)
        );
        assert_eq!(
            Message::parse(&good, unspecified, group, 255),
            Err(Malformed::BadField)
        );
        // A solicited advertisement to a multicast group.
        let advert = Message::NeighborAdvertisement {
            flags: AdvertFlags {
                solicited: true,
                ..AdvertFlags::default()
            },
            target,
            target_mac: None,
        }
        .emit();
        assert!(Message::parse(&advert, target, host, 255).is_ok());
        assert_eq!(
            Message::parse(&advert, target, ALL_NODES, 255),
            Err(Malformed::BadField)
        );
        // Other ICMPv6 types are not Neighbor Discovery.
        let mut echo = good;
        echo[0] = 128;
        assert_eq!(
            Message::parse(&echo, host, group, 255),
            Err(Malformed::BadField)
        );
    }

    #[test]
    fn unknown_and_misplaced_options_are_skipped() {
        let target = addr("fe80::2");
        // An unknown option, then a prefix option in a solicitation.
        let mut options = vec![200, 1, 0, 0, 0, 0, 0, 0, 3, 4, 64, 0xc0];
        options.resize(8 + 32, 0);
        let bytes = ns(target, &options);
        assert!(Message::parse(&bytes, addr("fe80::1"), solicited_node(target), 255).is_ok());
    }
}
