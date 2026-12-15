//! Network interfaces without a card: an Ethernet interface whose device
//! counts what it is asked to send, fed hostile frames and floods through
//! the receive path, and the configuration snapshot every CPU reads.

use alloc::{sync::Arc, vec, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicUsize, Ordering},
};

use net::{
    route::{protocol, scope, table, Insert, Kind as RouteKind, Prefix, Route, Selector},
    wire::{
        arp,
        ethernet::{self, ethertype, Mac},
        ndp,
    },
    Bytes,
};
use spin::Once;

use super::{check, sched::Join, Test, TestResult};
use crate::{
    mm,
    netdev::{
        self, config, ethernet as link, flags, neighbor, Address, Device, Frame, Interface,
        Offloads, ETHERNET_MTU,
    },
    percpu::{self, CpuSet},
};

pub(super) const TESTS: &[Test] = &[
    ("truncated_frames", truncated_frames),
    ("malformed_headers", malformed_headers),
    ("arp_flood", arp_flood),
    ("absurd_arp", absurd_arp),
    ("held_packets_bounded", held_packets_bounded),
    ("config_on_every_cpu", config_on_every_cpu),
];

const MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x01]);
const PEER_MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x02]);
/// The interface's address, in a /16 so a flood has room for many senders.
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 2);
/// How far the free memory may fall while the neighbor cache is full.
const MEMORY_SLACK: u64 = 4 << 20;

/// A card that sends nothing and counts the ARP replies it was given.
struct Wire {
    replies: AtomicUsize,
}

impl Device for Wire {
    fn transmit(&self, frame: Frame) {
        let reply = frame.header.ethertype == ethertype::ARP
            && arp::Message::parse(frame.packet.front())
                .is_ok_and(|message| message.operation == arp::Operation::Reply);
        if reply {
            self.replies.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn offloads(&self) -> Offloads {
        Offloads::default()
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}
}

/// The test interface, up with 10.9.0.1/16.
fn interface() -> &'static (Arc<Interface>, Arc<Wire>) {
    static INTERFACE: Once<(Arc<Interface>, Arc<Wire>)> = Once::new();
    INTERFACE.call_once(|| {
        let wire = Arc::new(Wire {
            replies: AtomicUsize::new(0),
        });
        let interface = netdev::add_ethernet(wire.clone(), MAC, ETHERNET_MTU, ETHERNET_MTU);
        interface.set_carrier(true);
        let index = interface.index;
        config::change(|draft| {
            draft.set_flags(index, flags::UP)?;
            let mut address = Address::permanent(index, interface.name, IpAddr::V4(ADDRESS), 16);
            address.broadcast = Some(Ipv4Addr::new(10, 9, 255, 255));
            draft.add_address(address)
        })
        .expect("the test interface comes up");
        (interface, wire)
    })
}

fn receive(frame: &[u8]) {
    link::receive(&interface().0, Bytes::copy_from(frame), false);
}

fn frame(dst: Mac, kind: u16, payload: &[u8]) -> Vec<u8> {
    let header = ethernet::Header {
        dst,
        src: PEER_MAC,
        ethertype: kind,
    };
    ethernet::frame(&header, payload)
}

/// A UDP datagram from the peer to port 9 of the interface, which no
/// socket holds.
fn udp_frame() -> Vec<u8> {
    let mut ip = vec![
        0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0, 10, 9, 0, 2, 10, 9, 0, 1,
    ];
    let udp = [0x30, 0x39, 0, 9, 0, 12, 0, 0, b'p', b'i', b'n', b'g'];
    let total = (ip.len() + udp.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    let mut sum = net::checksum::Sum::new();
    sum.add(&ip);
    ip[10..12].copy_from_slice(&sum.finish().to_be_bytes());
    ip.extend_from_slice(&udp);
    frame(MAC, ethertype::IPV4, &ip)
}

/// A neighbor solicitation for the interface's link-local address.
fn solicitation_frame() -> Vec<u8> {
    let target = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0x00ff, 0xfe00, 0x0001);
    let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0x00ff, 0xfe00, 0x0002);
    let packet = ndp::solicitation(src, PEER_MAC, target, None);
    frame(
        Mac::ipv6_multicast(ndp::solicited_node(target)),
        ethertype::IPV6,
        &packet.to_wire(),
    )
}

fn arp_frame(message: &arp::Message) -> Vec<u8> {
    message.frame(Mac::BROADCAST)
}

/// Every prefix of every kind of frame the interface takes.
fn truncated_frames() -> TestResult {
    let (interface, _) = interface();
    let request = arp::Message::request(PEER_MAC, PEER, ADDRESS);
    let frames = [arp_frame(&request), udp_frame(), solicitation_frame()];
    let errors = interface.stats().rx_errors;
    for whole in &frames {
        for len in 0..=whole.len() {
            receive(&whole[..len]);
        }
    }
    check(
        interface.stats().rx_errors > errors,
        "no truncated frame was counted as an error",
    )?;
    check(
        neighbor::entries()
            .iter()
            .any(|n| n.key.addr == IpAddr::V4(PEER) && n.mac == Some(PEER_MAC)),
        "the whole ARP request taught nothing",
    )
}

/// Frames whose headers lie: unknown and tagged ethertypes, IPv4 headers
/// with bad versions, lengths and checksums.
fn malformed_headers() -> TestResult {
    let (interface, _) = interface();
    let udp = udp_frame();
    for kind in [
        0x0000, 0x05dc, 0x0600, 0x8100, 0x88a8, 0x86dd, 0x0806, 0xffff,
    ] {
        let mut bad = udp.clone();
        bad[12..14].copy_from_slice(&u16::to_be_bytes(kind));
        receive(&bad);
    }
    let ip = ethernet::HEADER;
    let lies: [(usize, &[u8]); 9] = [
        (ip, &[0x55]),
        (ip, &[0x65]),
        (ip, &[0x44]),
        (ip, &[0x4f]),
        (ip + 2, &[0xff, 0xff]),
        (ip + 2, &[0, 19]),
        (ip + 2, &[0, 0]),
        (ip + 10, &[0xde, 0xad]),
        (ip + 6, &[0x20, 0x01]),
    ];
    let dropped = interface.stats().rx_dropped + interface.stats().rx_errors;
    for (at, bytes) in lies {
        let mut bad = udp.clone();
        bad[at..at + bytes.len()].copy_from_slice(bytes);
        receive(&bad);
    }
    check(
        interface.stats().rx_dropped + interface.stats().rx_errors >= dropped + 7,
        "malformed IPv4 headers were taken",
    )
}

/// Requests from tens of thousands of senders: the cache stays within its
/// capacity, and memory within a bound.
fn arp_flood() -> TestResult {
    let (interface, wire) = interface();
    neighbor::flush(interface.index);
    let baseline = mm::settled_stats().free_bytes;
    let replies = wire.replies.load(Ordering::Relaxed);
    let senders = 40_000u32;
    for n in 0..senders {
        let sender = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 9, 1, 0)) + n);
        let mac = Mac([
            0x02,
            0x10,
            (n >> 24) as u8,
            (n >> 16) as u8,
            (n >> 8) as u8,
            n as u8,
        ]);
        receive(&arp_frame(&arp::Message::request(mac, sender, ADDRESS)));
    }
    let (entries, _, _) = neighbor::held();
    check(entries <= 1024, "the neighbor cache grew past its capacity")?;
    check(entries > 0, "the flood taught the cache nothing")?;
    check(
        wire.replies.load(Ordering::Relaxed) - replies == senders as usize,
        "not every request was answered",
    )?;
    let low = mm::settled_stats().free_bytes;
    check(
        low + MEMORY_SLACK >= baseline,
        "a full neighbor cache took more memory than it should",
    )?;
    neighbor::flush(interface.index);
    Ok(())
}

/// ARP that no honest station sends: claims of this host's address,
/// senders that are broadcast, multicast or this card, other hardware and
/// protocol types, unknown operations.
fn absurd_arp() -> TestResult {
    let (_, wire) = interface();
    let claim = arp::Message::request(PEER_MAC, ADDRESS, PEER);
    let gratuitous_claim = arp::Message::gratuitous(PEER_MAC, ADDRESS);
    let mut from_broadcast = arp::Message::request(Mac::BROADCAST, PEER, ADDRESS);
    from_broadcast.sender_ip = Ipv4Addr::new(10, 9, 3, 1);
    let mut from_multicast = from_broadcast;
    from_multicast.sender_mac = Mac([0x01, 0, 0x5e, 0, 0, 1]);
    from_multicast.sender_ip = Ipv4Addr::new(10, 9, 3, 2);
    let mut from_us = from_broadcast;
    from_us.sender_mac = MAC;
    from_us.sender_ip = Ipv4Addr::new(10, 9, 3, 3);
    let mut loopback = from_broadcast;
    loopback.sender_mac = PEER_MAC;
    loopback.sender_ip = Ipv4Addr::LOCALHOST;
    let replies = wire.replies.load(Ordering::Relaxed);
    for message in [
        claim,
        gratuitous_claim,
        from_broadcast,
        from_multicast,
        from_us,
        loopback,
    ] {
        receive(&arp_frame(&message));
    }
    let good = arp_frame(&arp::Message::request(PEER_MAC, PEER, ADDRESS));
    let offsets: [(usize, &[u8]); 5] = [
        (0, &[0, 6]),
        (2, &[0x86, 0xdd]),
        (4, &[8]),
        (5, &[16]),
        (6, &[0, 9]),
    ];
    for (at, bytes) in offsets {
        let mut bad = good.clone();
        let at = ethernet::HEADER + at;
        bad[at..at + bytes.len()].copy_from_slice(bytes);
        receive(&bad);
    }
    check(
        wire.replies.load(Ordering::Relaxed) == replies,
        "absurd ARP was answered",
    )?;
    let entries = neighbor::entries();
    let learned = |addr: Ipv4Addr| entries.iter().any(|n| n.key.addr == IpAddr::V4(addr));
    check(
        !learned(ADDRESS),
        "a claim of this host's address was believed",
    )?;
    check(
        !(1..=3).any(|host| learned(Ipv4Addr::new(10, 9, 3, host))),
        "a sender MAC no station owns was learned",
    )?;
    check(
        config::config().is_local(IpAddr::V4(ADDRESS)),
        "a claim took the address away",
    )
}

/// Packets for neighbors that never answer: what waits stays within the
/// bound however many neighbors there are.
fn held_packets_bounded() -> TestResult {
    let (interface, _) = interface();
    neighbor::flush(interface.index);
    let body = Bytes::from_vec(vec![0x5a; 1400]);
    for n in 0..4_000u32 {
        let target = IpAddr::V4(Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 9, 64, 0)) + n));
        let packet = net::Packet::new(&[0x45; 20], net::Payload::from_bytes(body.clone()), false);
        for _ in 0..4 {
            neighbor::resolve(interface, target, packet.clone());
        }
    }
    let (entries, packets, bytes) = neighbor::held();
    neighbor::flush(interface.index);
    check(entries <= 1024, "the neighbor cache grew past its capacity")?;
    check(packets > 0, "nothing waited for a neighbor")?;
    check(
        bytes <= 4 << 20,
        "the packets waiting for neighbors passed their bound",
    )
}

/// A change is seen by every CPU once `change` returns, and so is undoing
/// it.
fn config_on_every_cpu() -> TestResult {
    let (interface, _) = interface();
    let index = interface.index;
    let dst = Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 0)), 16).expect("a prefix");
    let route = Route {
        table: table::MAIN,
        dst,
        kind: RouteKind::Unicast,
        gateway: Some(IpAddr::V4(PEER)),
        oif: index,
        prefsrc: None,
        metric: 7,
        protocol: protocol::STATIC,
        scope: scope::UNIVERSE,
    };
    let probe = IpAddr::V4(Ipv4Addr::new(10, 77, 1, 1));
    for present in [true, false] {
        if present {
            config::change(|draft| draft.add_route(route, Insert::ADD))
                .map_err(|_| "adding a route failed")?;
        } else {
            config::change(|draft| draft.delete_route(&Selector::new(table::MAIN, dst)))
                .map_err(|_| "deleting the route failed")?;
        }
        let generation = config::config().generation;
        let join = Join::new();
        let online = percpu::online();
        for cpu in online.iter() {
            join.spawn_on(CpuSet(1 << cpu), move || {
                let seen = config::config();
                check(seen.generation >= generation, "a CPU reads an old snapshot")?;
                let routed = seen
                    .route(probe, 0)
                    .is_some_and(|found| found.dst == dst && found.metric == 7);
                check(routed == present, "a CPU's routes disagree with the change")?;
                check(percpu::this().id == cpu, "a pinned thread ran elsewhere")
            })?;
        }
        join.wait(online.len())?;
    }
    Ok(())
}
