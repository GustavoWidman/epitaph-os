//! Frames an attacker on the link may send, through the parsers and the
//! neighbor cache as a receive path drives them: nothing panics, and the
//! cache never holds more entries or bytes than its bounds.

use crate::sim;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use net::bytes::Packet;
use net::ip;
use net::neighbor::{Cache, Config, Key, Resolve, Update};
use net::route::Preference;
use net::wire::{
    arp,
    ethernet::{self, ethertype, Mac},
    ndp,
};
use net::{Bytes, Instant};
use sim::Rng;

const IFINDEX: u32 = 2;
const HOST_MAC: Mac = Mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
const HOST_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);

fn host_v6() -> Ipv6Addr {
    "fe80::5054:ff:fe12:3456".parse().unwrap()
}

/// One frame through the receive path: Ethernet, then ARP into the cache,
/// or IP and, for ICMPv6, Neighbor Discovery into the cache.
fn receive(cache: &mut Cache<Packet>, now: Instant, frame: &[u8]) {
    let Ok(header) = ethernet::Header::parse(frame) else {
        return;
    };
    let body = &frame[header.len()..];
    match header.ethertype {
        ethertype::ARP => {
            let Ok(message) = arp::Message::parse(body) else {
                return;
            };
            // A probe teaches nothing; a claim to this host's address is
            // a conflict, not a neighbor.
            if message.sender_ip.is_unspecified() || message.sender_ip == HOST_V4 {
                return;
            }
            let update = if message.target_ip != HOST_V4 {
                Update::GRATUITOUS
            } else if message.operation == arp::Operation::Reply {
                Update::ARP_REPLY
            } else {
                Update::SOLICITATION
            };
            let key = Key {
                ifindex: IFINDEX,
                addr: IpAddr::V4(message.sender_ip),
            };
            cache.update(now, key, Some(message.sender_mac), update);
        }
        ethertype::IPV4 | ethertype::IPV6 => {
            let packet = Packet::from_wire(Bytes::copy_from(body));
            let Ok(datagram) = ip::parse(packet) else {
                return;
            };
            let (IpAddr::V6(src), IpAddr::V6(dst)) = (datagram.src, datagram.dst) else {
                let _ = datagram.udp();
                let _ = datagram.tcp();
                return;
            };
            if datagram.protocol != ip::ICMPV6 || datagram.icmp().is_err() {
                return;
            }
            let bytes = datagram.upper_payload().to_vec();
            let Ok(message) = ndp::Message::parse(&bytes, src, dst, datagram.ttl) else {
                return;
            };
            let key = |addr| Key {
                ifindex: IFINDEX,
                addr: IpAddr::V6(addr),
            };
            match message {
                ndp::Message::NeighborSolicitation {
                    source: Some(mac), ..
                }
                | ndp::Message::RouterSolicitation { source: Some(mac) } => {
                    cache.update(now, key(src), Some(mac), Update::SOLICITATION);
                }
                ndp::Message::NeighborAdvertisement {
                    flags,
                    target,
                    target_mac,
                } => {
                    let update =
                        Update::advertisement(flags.solicited, flags.override_, flags.router);
                    cache.update(now, key(target), target_mac, update);
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn ndp_frame(packet: Packet, dst: Mac) -> Vec<u8> {
    let src = Mac([0x52, 0x55, 0x0a, 0, 2, 2]);
    let header = ethernet::Header::new(dst, src, ethertype::IPV6);
    ethernet::frame(&header, &packet.to_wire())
}

fn samples() -> Vec<Vec<u8>> {
    let router: Ipv6Addr = "fe80::2".parse().unwrap();
    let advert = ndp::Message::NeighborAdvertisement {
        flags: ndp::AdvertFlags {
            router: true,
            solicited: true,
            override_: true,
        },
        target: router,
        target_mac: Some(Mac([0x52, 0x55, 0x0a, 0, 2, 2])),
    };
    let ra = ndp::Message::RouterAdvertisement(ndp::RouterAdvert {
        hop_limit: 64,
        managed: false,
        other: false,
        preference: Preference::default(),
        lifetime: 1800,
        reachable_time: 0,
        retrans_timer: 0,
        source: Some(Mac([0x52, 0x55, 0x0a, 0, 2, 2])),
        mtu: Some(1500),
        prefixes: vec![ndp::Prefix {
            prefix: "fec0::".parse().unwrap(),
            len: 64,
            on_link: true,
            autonomous: true,
            valid: 86400,
            preferred: 14400,
        }],
    });
    vec![
        arp::Message::request(Mac([2, 0, 0, 0, 0, 9]), Ipv4Addr::new(10, 0, 2, 9), HOST_V4)
            .frame(Mac::BROADCAST),
        arp::Message::gratuitous(Mac([2, 0, 0, 0, 0, 9]), Ipv4Addr::new(10, 0, 2, 9))
            .frame(Mac::BROADCAST),
        ndp_frame(
            ndp::solicitation(router, Mac([2, 0, 0, 0, 0, 9]), host_v6(), None),
            Mac::ipv6_multicast(ndp::solicited_node(host_v6())),
        ),
        ndp_frame(advert.packet(router, host_v6()), HOST_MAC),
        ndp_frame(ra.packet(router, ndp::ALL_NODES), Mac::BROADCAST),
    ]
}

fn assert_bounded(cache: &Cache<Packet>) {
    let config = cache.config;
    let (packets, bytes) = cache.held();
    assert!(cache.len() <= config.capacity, "{} entries", cache.len());
    assert!(packets <= config.capacity * config.queue_packets);
    assert!(bytes <= config.capacity * config.queue_bytes);
}

#[test]
fn truncated_and_corrupted_frames() {
    let mut cache = Cache::new(Config::default());
    let now = Instant::from_nanos(1);
    let mut rng = Rng::new(1);
    for frame in samples() {
        // The whole frame works, so the cuts below reach every parser.
        receive(&mut cache, now, &frame);
        for length in 0..=frame.len() {
            receive(&mut cache, now, &frame[..length]);
        }
        for _ in 0..20_000 {
            let mut bad = frame.clone();
            for _ in 0..=rng.below(4) {
                let at = rng.below(bad.len() as u64) as usize;
                bad[at] = rng.next() as u8;
            }
            let cut = bad.len() - rng.below(8) as usize;
            receive(&mut cache, now, &bad[..cut]);
        }
    }
    // The learning frames above made entries: ARP request and NDP NS.
    assert!(cache.len() >= 2);
    assert_bounded(&cache);
}

/// An attacker computes valid checksums, so Neighbor Discovery messages
/// reach the parser with any bytes at all.
#[test]
fn corrupted_neighbor_discovery_past_the_checksum() {
    let mut rng = Rng::new(2);
    let src: Ipv6Addr = "fe80::2".parse().unwrap();
    for frame in samples() {
        let body = &frame[ethernet::HEADER..];
        if body.first().map(|byte| byte >> 4) != Some(6) {
            continue;
        }
        let end = 40 + usize::from(u16::from_be_bytes([body[4], body[5]]));
        let message = &body[40..end];
        for _ in 0..100_000 {
            let mut bad = message.to_vec();
            for _ in 0..=rng.below(4) {
                let at = rng.below(bad.len() as u64) as usize;
                bad[at] = rng.next() as u8;
            }
            let cut = bad.len() - rng.below(bad.len() as u64 / 2) as usize;
            let _ = ndp::Message::parse(&bad[..cut], src, ndp::ALL_NODES, 255);
            let _ = ndp::Message::parse(&bad[..cut], Ipv6Addr::UNSPECIFIED, src, 255);
        }
    }
}

#[test]
fn absurd_arp_and_ndp_are_refused() {
    let mut cache = Cache::new(Config::default());
    let now = Instant::from_nanos(1);
    let station = Mac([2, 0, 0, 0, 0, 9]);
    let sender = Ipv4Addr::new(10, 0, 2, 9);
    let absurd = [
        arp::Message::request(Mac::BROADCAST, sender, HOST_V4),
        arp::Message::request(Mac([0x01, 0, 0x5e, 0, 0, 1]), sender, HOST_V4),
        arp::Message::request(Mac::ZERO, sender, HOST_V4),
        arp::Message::request(station, Ipv4Addr::BROADCAST, HOST_V4),
        arp::Message::request(station, Ipv4Addr::new(224, 0, 0, 1), HOST_V4),
        arp::Message::request(station, Ipv4Addr::LOCALHOST, HOST_V4),
    ];
    for message in absurd {
        receive(&mut cache, now, &message.frame(Mac::BROADCAST));
    }
    // Absurd hardware and protocol lengths.
    let good = arp::Message::request(station, sender, HOST_V4).frame(Mac::BROADCAST);
    for (at, value) in [(18, 255), (19, 255), (18, 0), (19, 0), (15, 0x86)] {
        let mut frame = good.clone();
        frame[at] = value;
        receive(&mut cache, now, &frame);
    }
    // Neighbor Discovery with a zero-length option.
    let mut ns = ndp::Message::NeighborSolicitation {
        target: host_v6(),
        source: None,
    }
    .emit();
    ns.extend_from_slice(&[1, 0, 2, 0, 0, 0, 0, 9]);
    let src: Ipv6Addr = "fe80::9".parse().unwrap();
    let group = ndp::solicited_node(host_v6());
    assert!(ndp::Message::parse(&ns, src, group, 255).is_err());
    assert!(cache.is_empty());
    // A claim to the host's own address is gratuitous: it creates nothing.
    let claim = arp::Message::gratuitous(station, HOST_V4);
    receive(&mut cache, now, &claim.frame(Mac::BROADCAST));
    assert!(cache.is_empty());
}

#[test]
fn floods_stay_within_the_bounds() {
    let mut cache = Cache::new(Config::default());
    let mut rng = Rng::new(7);
    let mut now = Instant::from_nanos(1);
    let addresses = 2_000_000u32;
    // Replies and gratuitous ARP for addresses never asked about create
    // nothing.
    for index in 0..addresses {
        let sender = Ipv4Addr::from(0x0a00_0000 + index);
        let mac = Mac([
            2,
            0,
            (index >> 16) as u8,
            (index >> 8) as u8,
            index as u8,
            1,
        ]);
        let mut reply = arp::Message::request(mac, sender, HOST_V4);
        reply.operation = arp::Operation::Reply;
        receive(&mut cache, now, &reply.frame(HOST_MAC));
        let announce = arp::Message::gratuitous(mac, sender);
        receive(&mut cache, now, &announce.frame(Mac::BROADCAST));
    }
    assert!(cache.is_empty());
    // Requests for the host from as many addresses: every one creates an
    // entry, and the cache stays within its capacity.
    for index in 0..addresses {
        let sender = Ipv4Addr::from(0x0a00_0000 + index);
        let mac = Mac([
            2,
            0,
            (index >> 16) as u8,
            (index >> 8) as u8,
            index as u8,
            1,
        ]);
        let request = arp::Message::request(mac, sender, HOST_V4);
        receive(&mut cache, now, &request.frame(Mac::BROADCAST));
        if index % 100_000 == 0 {
            assert_bounded(&cache);
            now = now + std::time::Duration::from_millis(rng.below(100));
        }
    }
    assert_bounded(&cache);
    assert!(cache.len() > cache.config.capacity / 2);
    // A program sending to as many unresolved neighbors, with full
    // packets: entries and held bytes stay bounded, and once nothing can
    // be evicted new neighbors are refused.
    let mut refused = 0;
    let full = Bytes::from_vec(vec![0; 1500]);
    for index in 0..400_000u32 {
        let key = Key {
            ifindex: IFINDEX,
            addr: IpAddr::V4(Ipv4Addr::from(0xc0a8_0000 + index % 1100)),
        };
        let packet = Packet::from_wire(full.clone());
        if let Resolve::Dropped(_) = cache.resolve(now, key, packet, 1500) {
            refused += 1;
        }
    }
    assert_bounded(&cache);
    assert!(refused > 0);
    // Time passes: every resolution fails, and the failed and stale
    // entries go away.
    for _ in 0..200 {
        now = now + std::time::Duration::from_secs(1);
        cache.poll(now);
    }
    assert_eq!(cache.held(), (0, 0));
    assert!(cache.is_empty());
    assert_eq!(cache.next_deadline(), None);
}

/// Reads every message and attribute of `bytes` as a request is read, and
/// counts them.
fn read_netlink(bytes: &[u8]) -> usize {
    use net::netlink::{
        messages, AddressBody, Attributes, LinkBody, Message, NeighborBody, RouteBody,
    };
    fn read<T: net::netlink::Body>(message: &Message) -> usize {
        let Ok((_, rest)) = message.parse::<T>() else {
            return 0;
        };
        let attributes = Attributes::new(rest);
        for (kind, value) in attributes.iter() {
            assert!(value.len() < rest.len());
            assert!(attributes.get(kind).is_some());
            for v6 in [false, true] {
                let _ = attributes.ip(kind, v6);
            }
            let _ = attributes.u32(kind);
            let _ = attributes.string(kind);
        }
        attributes.iter().count()
    }
    messages(bytes)
        .map(|message| {
            1 + read::<LinkBody>(&message)
                + read::<AddressBody>(&message)
                + read::<RouteBody>(&message)
                + read::<NeighborBody>(&message)
        })
        .sum()
}

#[test]
fn netlink_requests() {
    use net::netlink::{flags, ifa, kind, AddressBody, Header, Writer};
    let mut writer = Writer::new(usize::MAX);
    for seq in 0..4 {
        let header = Header {
            kind: kind::NEW_ADDRESS,
            flags: flags::REQUEST,
            seq,
            port: 0,
        };
        writer.message(header, &AddressBody::default(), |out| {
            out.ip(ifa::LOCAL, HOST_V4.into());
            out.string(ifa::LABEL, b"eth0:1");
            out.ip(ifa::ADDRESS, host_v6().into());
            out.bytes(99, &[]);
        });
    }
    let sample = writer.into_bytes();
    let whole = read_netlink(&sample);
    assert!(whole > 4);
    for length in 0..sample.len() {
        assert!(read_netlink(&sample[..length]) <= whole);
    }
    let mut rng = Rng::new(11);
    for _ in 0..20_000 {
        let mut bytes = sample.clone();
        for _ in 0..1 + rng.below(6) {
            let at = rng.below(bytes.len() as u64) as usize;
            // Lengths of zero, one, and all ones are the likeliest to slip
            // through a check.
            bytes[at] = match rng.below(4) {
                0 => 0,
                1 => 1,
                2 => 0xff,
                _ => rng.next() as u8,
            };
        }
        bytes.truncate(rng.below(bytes.len() as u64 + 1) as usize);
        // Every message takes 16 bytes and every attribute 4.
        assert!(read_netlink(&bytes) <= bytes.len());
    }
}
