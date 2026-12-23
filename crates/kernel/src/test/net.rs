//! Network interfaces without a card: an Ethernet interface whose device
//! counts what it is asked to send, fed hostile frames and floods through
//! the receive path, and the configuration snapshot every CPU reads.

use alloc::{sync::Arc, vec, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use net::{
    bytes::{Checksum, PIECES},
    conf::{Whose, V4, V6},
    gso, ip,
    netlink::ifla_br,
    route::{protocol, table, Flow, Insert, Kind as RouteKind, Prefix, Route, Selector},
    vnet,
    wire::{
        arp,
        ethernet::{self, ethertype, Mac},
        ndp,
        protocol::UDP,
        tcp::{self, Flags},
    },
    Bytes, Payload,
};
use spin::Once;

use super::{check, sched::Join, Test, TestResult};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    inet::tcp::Count,
    mm,
    namespace::{skip_inodes, Net, NetNs},
    netdev::{
        self, above::bridge_of, bridge, config, doorbell::Bell, ethernet as link, flags, links,
        macvlan, neighbor, wireguard, Address, Device, Frame, Interface, Offloads, ETHERNET_MTU,
    },
    percpu::{self, CpuSet},
    process::work,
    sched::{
        self,
        timer::{self, Expiry, TimerKey},
        WaitQueue,
    },
    sync::IrqSpinLock,
    time,
};

pub(super) const TESTS: &[Test] = &[
    ("truncated_frames", truncated_frames),
    ("malformed_headers", malformed_headers),
    ("arp_flood", arp_flood),
    ("absurd_arp", absurd_arp),
    ("held_packets_bounded", held_packets_bounded),
    ("advert_flood", advert_flood),
    ("advert_forever", advert_forever),
    ("advert_renews_route", advert_renews_route),
    ("martian_sources", martian_sources),
    ("config_on_every_cpu", config_on_every_cpu),
    ("card_in_a_namespace", card_in_a_namespace),
    ("card_address", card_address),
    ("slow_card_address", slow_card_address),
    ("bridge_refusals", bridge_refusals),
    ("pile_of_many_namespaces", pile_of_many_namespaces),
    ("failed_change_of_tunnel", failed_change_of_tunnel),
    ("last_hold_in_interrupt", last_hold_in_interrupt),
    ("last_snapshot_in_interrupt", last_snapshot_in_interrupt),
    ("numbers_do_not_repeat", numbers_do_not_repeat),
    ("told_once_of_a_cut_packet", told_once_of_a_cut_packet),
    ("closed_connections_limits", closed_connections_limits),
    ("merged_segments_pass_through", merged_segments_pass_through),
    ("merged_segments_too_big", merged_segments_too_big),
    ("card_leaves_with_segments", card_leaves_with_segments),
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
        Net::INITIAL
            .change(|draft| {
                draft.set_flags(index, flags::UP | flags::MULTICAST)?;
                let mut address =
                    Address::permanent(index, interface.name, IpAddr::V4(ADDRESS), 16);
                address.broadcast = Some(Ipv4Addr::new(10, 9, 255, 255));
                draft.add_address(address)
            })
            .expect("the test interface comes up");
        (interface, wire)
    })
}

fn receive(frame: &[u8]) {
    link::receive(
        &interface().0,
        Payload::from_bytes(Bytes::copy_from(frame)),
        &vnet::Header::default(),
    );
}

fn frame(dst: Mac, kind: u16, payload: &[u8]) -> Vec<u8> {
    let header = ethernet::Header::new(dst, PEER_MAC, kind);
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
        neighbor::entries(&Net::INITIAL)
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
    neighbor::flush(&Net::INITIAL, interface.index);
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
    let (entries, _, _) = neighbor::held(&Net::INITIAL);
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
    neighbor::flush(&Net::INITIAL, interface.index);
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
    let entries = neighbor::entries(&Net::INITIAL);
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
        Net::INITIAL.config().is_local(IpAddr::V4(ADDRESS)),
        "a claim took the address away",
    )
}

/// Packets for neighbors that never answer: what waits stays within the
/// bound however many neighbors there are.
fn held_packets_bounded() -> TestResult {
    let (interface, _) = interface();
    neighbor::flush(&Net::INITIAL, interface.index);
    let body = Bytes::from_vec(vec![0x5a; 1400]);
    for n in 0..4_000u32 {
        let target = IpAddr::V4(Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 9, 64, 0)) + n));
        let packet = net::Packet::new(
            &[0x45; 20],
            Payload::from_bytes(body.clone()),
            Checksum::Unchecked,
        );
        for _ in 0..4 {
            neighbor::resolve(interface, target, packet.clone());
        }
    }
    let (entries, packets, bytes) = neighbor::held(&Net::INITIAL);
    neighbor::flush(&Net::INITIAL, interface.index);
    check(entries <= 1024, "the neighbor cache grew past its capacity")?;
    check(packets > 0, "nothing waited for a neighbor")?;
    check(
        bytes <= 4 << 20,
        "the packets waiting for neighbors passed their bound",
    )
}

/// A router advertisement from the router `fe80::<router>` of one /64
/// prefix on the link, valid for `valid` seconds, and for addresses when
/// `autonomous`.
fn advert_frame(router: u16, prefix: Ipv6Addr, valid: u32, autonomous: bool) -> Vec<u8> {
    let advert = ndp::Message::RouterAdvertisement(ndp::RouterAdvert {
        hop_limit: 64,
        managed: false,
        other: false,
        lifetime: 1800,
        reachable_time: 0,
        retrans_timer: 0,
        source: Some(PEER_MAC),
        mtu: None,
        prefixes: vec![ndp::Prefix {
            prefix,
            len: 64,
            on_link: true,
            autonomous,
            valid,
            preferred: valid,
        }],
    });
    let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 1, router);
    let packet = advert.packet(src, ndp::ALL_NODES);
    frame(
        Mac::ipv6_multicast(ndp::ALL_NODES),
        ethertype::IPV6,
        &packet.to_wire(),
    )
}

/// What the test interface learned from advertisements: addresses and
/// routes.
fn learned() -> (usize, usize) {
    let index = interface().0.index;
    let config = Net::INITIAL.config();
    let addresses = config
        .addresses_of(index)
        .filter(|a| a.valid_until.is_some())
        .count();
    let routes = config.timed_routes.iter();
    (addresses, routes.filter(|(r, _)| r.oif == index).count())
}

/// Takes the interface down and up, which forgets what it learned.
fn forget_adverts() -> TestResult {
    let index = interface().0.index;
    for wanted in [flags::MULTICAST, flags::MULTICAST | flags::UP] {
        Net::INITIAL
            .change(|draft| draft.set_flags(index, wanted))
            .map_err(|_| "the test interface does not change state")?;
    }
    check(
        learned() == (0, 0),
        "a link that went down kept its prefixes",
    )
}

/// Advertisements of thousands of prefixes by as many routers leave a
/// bounded number of addresses and routes.
fn advert_flood() -> TestResult {
    forget_adverts()?;
    for n in 0..3_000u16 {
        let prefix = Ipv6Addr::new(0x2001, 0xdb8, n, 0, 0, 0, 0, 0);
        receive(&advert_frame(n + 1, prefix, 3600, true));
    }
    let (addresses, routes) = learned();
    forget_adverts()?;
    check(addresses > 0 && routes > 0, "no advertisement was taken")?;
    check(
        addresses <= config::MAX_ADVERTISED_ADDRESSES,
        "advertised addresses passed their bound",
    )?;
    check(
        routes <= config::MAX_ADVERTISED_ROUTES,
        "advertised routes passed their bound",
    )
}

/// A prefix valid forever is on the link, and one withdrawn is not.
fn advert_forever() -> TestResult {
    forget_adverts()?;
    let index = interface().0.index;
    let prefix = Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 0);
    let on_link = || {
        let config = Net::INITIAL.config();
        let flow = Flow::to(IpAddr::V6(Ipv6Addr::from(u128::from(prefix) | 7)));
        let found = config.find(&flow);
        found.is_ok_and(|found| found.hop.oif == index && found.hop.gateway.is_none())
    };
    receive(&advert_frame(1, prefix, u32::MAX, false));
    let present = on_link();
    receive(&advert_frame(1, prefix, 0, false));
    let withdrawn = !on_link();
    forget_adverts()?;
    check(present, "a prefix valid forever is not on the link")?;
    check(withdrawn, "a withdrawn prefix is still on the link")
}

/// An advertisement that only makes a route last longer takes effect.
fn advert_renews_route() -> TestResult {
    forget_adverts()?;
    let index = interface().0.index;
    let prefix = Ipv6Addr::new(0x2001, 0xdb8, 0xfffe, 0, 0, 0, 0, 0);
    let ends = || {
        let config = Net::INITIAL.config();
        let mut routes = config.timed_routes.iter();
        routes
            .find(|(route, _)| route.oif == index && route.dst.addr() == prefix)
            .and_then(|&(_, at)| at)
    };
    receive(&advert_frame(1, prefix, 100, false));
    let first = ends();
    receive(&advert_frame(1, prefix, 1000, false));
    let second = ends();
    forget_adverts()?;
    check(first.is_some(), "the advertised route does not end")?;
    check(second > first, "the route ends when it did before")
}

/// Datagrams that claim to come from this host or from a group are
/// dropped before any protocol sees them.
fn martian_sources() -> TestResult {
    let (interface, _) = interface();
    let sources = [
        ADDRESS,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(224, 0, 0, 1),
    ];
    for source in sources {
        let mut martian = udp_frame();
        let ip = &mut martian[ethernet::HEADER..];
        ip[12..16].copy_from_slice(&source.octets());
        ip[10..12].fill(0);
        let mut sum = net::checksum::Sum::new();
        sum.add(&ip[..20]);
        let sum = sum.finish().to_be_bytes();
        ip[10..12].copy_from_slice(&sum);
        let before = interface.stats().rx_dropped;
        receive(&martian);
        check(
            interface.stats().rx_dropped == before + 1,
            "a packet with a martian source was not dropped",
        )?;
    }
    Ok(())
}

/// A change is seen by every CPU once `change` returns, and so is undoing
/// it.
fn config_on_every_cpu() -> TestResult {
    let (interface, _) = interface();
    let index = interface.index;
    let dst = Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 0)), 16).expect("a prefix");
    let route = Route {
        gateway: Some(IpAddr::V4(PEER)),
        oif: index,
        metric: 7,
        protocol: protocol::STATIC,
        ..Route::new(table::MAIN, dst, RouteKind::Unicast)
    };
    let probe = IpAddr::V4(Ipv4Addr::new(10, 77, 1, 1));
    for present in [true, false] {
        if present {
            Net::INITIAL
                .change(|draft| draft.add_route(route.clone(), Insert::ADD))
                .map_err(|_| "adding a route failed")?;
        } else {
            Net::INITIAL
                .change(|draft| draft.delete_route(&Selector::new(table::MAIN, dst)))
                .map_err(|_| "deleting the route failed")?;
        }
        let generation = Net::INITIAL.config().generation;
        let join = Join::new();
        let online = percpu::online();
        for cpu in online.iter() {
            join.spawn_on(CpuSet(1 << cpu), move || {
                let seen = Net::INITIAL.config();
                check(seen.generation >= generation, "a CPU reads an old snapshot")?;
                let routed = seen
                    .find(&Flow::to(probe))
                    .is_ok_and(|found| found.route.dst == dst && found.route.metric == 7);
                check(routed == present, "a CPU's routes disagree with the change")?;
                check(percpu::this().id == cpu, "a pinned thread ran elsewhere")
            })?;
        }
        join.wait(online.len())?;
    }
    Ok(())
}

/// A card moved to a network namespace receives there, and comes back when
/// that ends.
fn card_in_a_namespace() -> TestResult {
    work::start_orphans();
    let wire = Arc::new(Wire {
        replies: AtomicUsize::new(0),
    });
    let card = netdev::add_ethernet(wire, MAC, ETHERNET_MTU, ETHERNET_MTU);
    let port = card.port.clone();
    let net = NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace")?;
    let moved = links::relocate(&card, &net, None, NOBODY).map_err(|_| "it did not move")?;
    let here = |net: &Net| net.config().link_named(card.name.as_bytes()).is_some();
    check(moved.index == card.index, "it has another index")?;
    check(here(&net) && !here(&Net::INITIAL), "it is in both or none")?;
    let dropped = port.stats().rx_dropped;
    let unchecked = vnet::Header::default();
    link::receive(
        &port,
        Payload::from_bytes(Bytes::copy_from(&udp_frame())),
        &unchecked,
    );
    check(
        port.stats().rx_dropped == dropped + 1,
        "it took a frame while down",
    )?;
    let _ = net.change(|draft| draft.set_flags(moved.index, flags::UP));
    link::receive(
        &port,
        Payload::from_bytes(Bytes::copy_from(&solicitation_frame())),
        &unchecked,
    );
    check(
        port.stats().rx_dropped == dropped + 1,
        "it took no frame while up",
    )?;
    drop(net);
    wait_for_work()?;
    check(here(&Net::INITIAL), "it did not come back")?;
    check(!port.is_up(), "it came back up")
}

/// No socket asked for a change.
const NOBODY: config::Origin = config::Origin {
    port: 0,
    seq: 0,
    echo: false,
};

/// A card that keeps the address it was told, or refuses to, once it is let
/// answer.
#[derive(Default)]
struct Station {
    mac: IrqSpinLock<Mac>,
    refuses: AtomicBool,
    /// It answers nothing before this is gone again.
    waits: AtomicBool,
    /// It was told an address.
    told: AtomicBool,
}

impl Device for Station {
    fn transmit(&self, _: Frame) {}

    fn offloads(&self) -> Offloads {
        Offloads::default()
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}

    fn permanent_mac(&self) -> Option<Mac> {
        Some(MAC)
    }

    fn set_mac(&self, mac: Mac) -> Result<(), Errno> {
        self.told.store(true, Ordering::Release);
        while self.waits.load(Ordering::Acquire) {
            sched::sleep(Duration::from_millis(1));
        }
        if self.refuses.load(Ordering::Relaxed) {
            return Err(Errno::EINVAL);
        }
        *self.mac.lock() = mac;
        Ok(())
    }
}

/// A card's device and its interface have the same address after a change,
/// after one the device refuses, and after one that fails for another reason
/// once the device had agreed.
fn card_address() -> TestResult {
    const CHOSEN: Mac = Mac([0x02, 0, 0, 0, 0, 0x11]);
    const OTHER: Mac = Mac([0x02, 0, 0, 0, 0, 0x12]);
    let station = Arc::new(Station {
        mac: IrqSpinLock::new(MAC),
        ..Station::default()
    });
    let card = netdev::add_ethernet(station.clone(), MAC, ETHERNET_MTU, ETHERNET_MTU);
    let index = card.index;
    let set = |mac, mtu| {
        links::set_mac(&Net::INITIAL, index, mac, None, |draft| {
            draft.set_mac(index, mac)?;
            draft.set_mtu(index, mtu)
        })
    };
    let has = |mac| {
        let config = Net::INITIAL.config();
        let link = config.link(index).map(|link| link.interface.mac);
        *station.mac.lock() == mac && link == Some(mac)
    };
    check(card.mac_origin() == 0, "its first address is not its own")?;
    check(set(CHOSEN, ETHERNET_MTU).is_ok(), "it took no address")?;
    check(has(CHOSEN), "it has another address")?;
    check(card.mac_origin() == 3, "nobody chose its address")?;
    let failed = set(OTHER, ETHERNET_MTU + 1);
    check(failed == Err(Errno::EINVAL), "it took too large an MTU")?;
    check(has(CHOSEN), "a change that failed left an address behind")?;
    let failed = set(Mac::BROADCAST, ETHERNET_MTU);
    check(failed == Err(Errno::EADDRNOTAVAIL), "it took every address")?;
    station.refuses.store(true, Ordering::Relaxed);
    let refused = set(OTHER, ETHERNET_MTU);
    check(refused == Err(Errno::EINVAL), "nobody heard of the refusal")?;
    check(has(CHOSEN), "a refusal left an address behind")?;
    check(
        card.permanent_mac() == Some(MAC),
        "it was made with another",
    )
}

/// While a card takes its time to take an address, other interfaces come and
/// go. One that moves away meanwhile keeps the address it had, and so does
/// its device.
fn slow_card_address() -> TestResult {
    const CHOSEN: Mac = Mac([0x02, 0, 0, 0, 0, 0x13]);
    let station = Arc::new(Station {
        mac: IrqSpinLock::new(MAC),
        waits: AtomicBool::new(true),
        ..Station::default()
    });
    let card = netdev::add_ethernet(station.clone(), MAC, ETHERNET_MTU, ETHERNET_MTU);
    let (index, port) = (card.index, card.port.clone());
    let away = NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace")?;
    let join = Join::new();
    join.spawn(move || {
        let set = |draft: &mut config::Draft| draft.set_mac(index, CHOSEN);
        let set = links::set_mac(&Net::INITIAL, index, CHOSEN, None, set);
        check(set == Err(Errno::ENODEV), "a link that is gone took it")
    })?;
    let meanwhile = || {
        let told = comes_soon(|| station.told.load(Ordering::Acquire));
        check(told, "the card was told no address")?;
        let [one, other] = [CHOSEN, MAC].map(|mac| links::Wanted {
            mac,
            ..links::Wanted::default()
        });
        let made = links::add_veth((&away, one), (&away, other), NOBODY);
        let made = made.map_err(|_| "no pair of interfaces")?;
        let gone = links::delete(&made, None);
        check(gone.is_ok(), "the pair does not go")?;
        let moved = links::relocate(&card, &away, None, NOBODY);
        check(moved.is_ok(), "the card does not move")
    };
    let result = meanwhile();
    station.waits.store(false, Ordering::Release);
    join.wait(1)?;
    result?;
    check(*station.mac.lock() == MAC, "its device has the address")?;
    let link = port.interface().ok_or("the card is nowhere")?;
    check(link.mac == MAC, "its interface has the address")
}

/// Whether `done` comes to hold in time, while others run.
fn comes_soon(mut done: impl FnMut() -> bool) -> bool {
    let deadline = time::now() + Duration::from_secs(2);
    while !done() {
        if time::now() >= deadline {
            return false;
        }
        sched::sleep(Duration::from_millis(1));
    }
    true
}

/// A bridge refuses what it would not do and a network would miss. Linux does
/// it.
fn bridge_refusals() -> TestResult {
    let port = bridge::port(false);
    let bridge = bridge_of(&port).ok_or("it is no bridge")?;
    let set = |kind, value| bridge.change(|layout| layout.set(kind, value));
    let refused = Err(Errno::EOPNOTSUPP);
    check(
        set(ifla_br::MCAST_QUERIER, 1) == refused,
        "it would ask who listens to a group",
    )?;
    check(
        set(ifla_br::MCAST_QUERIER, 0).is_ok(),
        "it cannot be told not to ask",
    )?;
    check(
        set(ifla_br::MCAST_SNOOPING, 0).is_ok(),
        "it cannot be told not to listen",
    )
}

/// Interfaces on one go as many at once when each is in a namespace of its
/// own as when they share one, so that a pile takes steps by its size and not
/// by the square of that.
fn pile_of_many_namespaces() -> TestResult {
    const COUNT: usize = 2 * links::TOGETHER + 1;
    let wire = Arc::new(Wire {
        replies: AtomicUsize::new(0),
    });
    let card = netdev::add_ethernet(wire, MAC, ETHERNET_MTU, ETHERNET_MTU);
    let mut nets = Vec::new();
    for number in 0..COUNT {
        let net = NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace")?;
        let port = macvlan::port(&card.port, macvlan::mode::PRIVATE);
        let [.., high, low] = number.to_be_bytes();
        let wanted = links::Wanted {
            mac: Mac([0x02, 0, 0, 1, high, low]),
            ..links::Wanted::default()
        };
        links::add(&net, &port, &wanted, None).map_err(|_| "no interface on the card")?;
        nets.push(net);
    }
    let parts = links::count_parts(&card.port).map_err(|_| "the pile stays")?;
    let left = nets.iter().any(|net| net.config().links.len() > 1);
    let has_above = card.port.above().is_some();
    links::unplug(&card.port);
    check(!left, "an interface stays in its namespace")?;
    check(!has_above, "the card still has something on it")?;
    check(parts == 3, "the pile went in another number of parts")
}

/// A change that fails after it brought a WireGuard interface up or down
/// leaves its sockets as they were.
fn failed_change_of_tunnel() -> TestResult {
    let net = Net::INITIAL;
    let wanted = links::Wanted {
        name: b"tunnel%d",
        ..links::Wanted::default()
    };
    let port = wireguard::port(&net).map_err(|_| "no memory for it")?;
    let tunnel = wireguard::of(&port).ok_or("it is no tunnel")?;
    let interface = links::add(&net, &port, &wanted, None).map_err(|_| "no interface")?;
    let turn = |flags, end: Result<(), Errno>| {
        net.change(|draft| {
            draft.set_flags(interface.index, flags)?;
            end
        })
    };
    let steps = [
        (flags::UP, Err(Errno::EIO), false),
        (flags::UP, Ok(()), true),
        (0, Err(Errno::EIO), true),
        (0, Ok(()), false),
    ];
    let went = steps.iter().try_for_each(|&(flags, end, up)| {
        check(turn(flags, end) == end, "a change ended in another way")?;
        check(tunnel.is_up() == up, "the sockets do not fit the interface")
    });
    links::delete(&interface, None).map_err(|_| "it does not go away")?;
    went
}

/// A marker behind the work the test left on the FIFO.
fn wait_for_work() -> TestResult {
    struct Marker(AtomicBool, WaitQueue);

    impl work::Work for Marker {
        fn run(self: Arc<Self>, _: work::By) {
            self.0.store(true, Ordering::Release);
            self.1.wake_one();
        }
    }

    let marker = Arc::new(Marker(AtomicBool::new(false), WaitQueue::new()));
    work::orphan(marker.clone());
    let deadline = time::now() + Duration::from_secs(2);
    marker
        .1
        .wait_until_deadline(Some(deadline), || {
            marker.0.load(Ordering::Acquire).then_some(())
        })
        .ok_or("orphaned work did not finish")
}

static WATCHED: AtomicU64 = AtomicU64::new(0);
static ENDS: AtomicUsize = AtomicUsize::new(0);
static ON_WORKER: AtomicBool = AtomicBool::new(false);
static INTERRUPTIBLE: AtomicBool = AtomicBool::new(false);

/// Called at the end of interface teardown, once for the whole namespace.
pub(crate) fn ended(net: &Net) {
    if WATCHED.load(Ordering::Acquire) == net.origin.inode {
        ON_WORKER.store(
            sched::current().name() == "orphaned_work",
            Ordering::Relaxed,
        );
        let enabled = CurrentArch::cpu().disable_interrupts();
        CurrentArch::cpu().restore_interrupts(enabled);
        INTERRUPTIBLE.store(enabled, Ordering::Relaxed);
        ENDS.fetch_add(1, Ordering::Release);
    }
}

/// The local timer must be able to return to the interrupted quota holder.
fn drop_in_interrupt<T: Send + Sync + 'static>(value: T) -> TestResult {
    struct Last<T>(T, Arc<AtomicBool>);

    impl<T: Send + Sync> Expiry for Last<T> {
        fn expire(self: Arc<Self>, _: TimerKey) {
            let Last(value, done) = Arc::into_inner(self).expect("only the timer holds it");
            drop(value);
            done.store(true, Ordering::Release);
        }
    }

    let done = Arc::new(AtomicBool::new(false));
    cred::NsCount::with_quotas_locked(|| {
        let deadline = time::now() + Duration::from_secs(2);
        timer::arm(time::now(), Arc::new(Last(value, done.clone())));
        while !done.load(Ordering::Acquire) {
            check(time::now() < deadline, "the timer did not run")?;
            crate::sync::relax();
        }
        Ok(())
    })?;
    wait_for_work()
}

fn last_hold_in_interrupt() -> TestResult {
    work::start_orphans();
    let net = NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace")?;
    let id = cred::namespace_id(net.origin.inode);
    WATCHED.store(net.origin.inode, Ordering::Release);
    drop_in_interrupt(net)?;
    check(
        ENDS.load(Ordering::Acquire) == 1,
        "wrong number of teardowns",
    )?;
    check(
        ON_WORKER.load(Ordering::Relaxed),
        "teardown ran outside orphaned_work",
    )?;
    check(
        INTERRUPTIBLE.load(Ordering::Relaxed),
        "interfaces went with interrupts masked",
    )?;
    check(
        cred::NsCount::next_after(id - 1).is_none_or(|(next, ..)| next != id),
        "the namespace is still counted",
    )
}

/// An old configuration can outlive the worker, as a router solicitation
/// can keep an interface after the namespace has ended.
fn last_snapshot_in_interrupt() -> TestResult {
    work::start_orphans();
    let net = NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace")?;
    let id = cred::namespace_id(net.origin.inode);
    let snapshot = net.config();
    drop(net);
    wait_for_work()?;
    let counted = || cred::NsCount::next_after(id - 1).is_some_and(|(next, ..)| next == id);
    check(counted(), "the snapshot lost its namespace")?;
    drop_in_interrupt(snapshot)?;
    check(!counted(), "the snapshot left its namespace counted")
}

/// However many namespaces there have been, a new one is told from those in
/// use, the initial one included.
fn numbers_do_not_repeat() -> TestResult {
    const TURN: u64 = 1 << 32;
    let new = || NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace");
    let first = new()?;
    // The next one made has the same low half.
    skip_inodes(TURN - 1);
    let second = new()?;
    check(
        first.origin.inode != second.origin.inode && *first != *second,
        "two namespaces have one number",
    )?;
    let to_initial = TURN + NetNs::INITIAL.origin.inode;
    skip_inodes(to_initial - 1 - second.origin.inode % TURN);
    let third = new()?;
    check(
        *third != Net::INITIAL && third.origin.inode != Net::INITIAL.origin.inode,
        "a new namespace passes for the initial one",
    )
}

/// A card that cuts no packets and has a doorbell.
struct Ringing {
    bell: Once<Bell>,
    /// The frames it was given.
    frames: AtomicUsize,
    /// How many of them were there each time it was told.
    told: IrqSpinLock<Vec<usize>>,
}

impl Device for Ringing {
    fn transmit(&self, _frame: Frame) {
        self.frames.fetch_add(1, Ordering::Relaxed);
        if !self.bell.get().is_some_and(|bell| bell.waits()) {
            self.ring();
        }
    }

    fn ring(&self) {
        self.told.lock().push(self.frames.load(Ordering::Relaxed));
    }

    fn offloads(&self) -> Offloads {
        Offloads::default()
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}
}

/// A card is told of all the frames that one packet is cut into at once, not of
/// each.
fn told_once_of_a_cut_packet() -> TestResult {
    const SIZE: usize = 1000;
    const COUNT: usize = 4;
    let card = Arc::new(Ringing {
        bell: Once::new(),
        frames: AtomicUsize::new(0),
        told: IrqSpinLock::new(Vec::new()),
    });
    let bell = Bell::of(card.clone()).ok_or("no doorbell is left")?;
    card.bell.call_once(|| bell);
    let interface = netdev::add_ethernet(card.clone(), MAC, ETHERNET_MTU, ETHERNET_MTU);
    let route = ip::Route {
        src: IpAddr::V4(ADDRESS),
        dst: IpAddr::V4(PEER),
        ttl: 64,
        tos: 0,
        dont_fragment: true,
        offload: true,
    };
    let udp = [0x30, 0x39, 0, 9, 0, 0, 0, 0];
    let data = Payload::from_bytes(Bytes::from_vec(vec![0; COUNT * SIZE]));
    let mut packet = ip::build(&route, UDP, &udp, 6, data);
    packet.gso = Some(SIZE as u16);
    link::send(&interface, PEER_MAC, packet);
    let told = card.told.lock().clone();
    check(told == [COUNT], "the card was not told once of all frames")
}

/// Those of the first network namespace leave no room for others and take none
/// of theirs.
fn closed_connections_limits() -> TestResult {
    static ALL: AtomicUsize = AtomicUsize::new(0);
    const EACH: usize = 6;
    const MOST: usize = 10;
    let first = Count::new(None);
    let (one, other) = (Count::new(Some(&ALL)), Count::new(Some(&ALL)));
    let fill = |count: &Count| (0..2 * MOST).filter(|_| count.add(EACH, MOST)).count();
    check(
        fill(&one) == EACH,
        "a namespace has more or less than its limit",
    )?;
    check(
        fill(&other) == MOST - EACH,
        "two have more or less than all may",
    )?;
    check(
        other.get() == MOST - EACH,
        "one is counted that had no room",
    )?;
    check(
        fill(&first) == EACH,
        "others take the room of the first namespace",
    )?;
    first.remove();
    check(
        fill(&other) == 0,
        "the first namespace's room went to another",
    )?;
    drop(one);
    let left = EACH - other.get();
    check(fill(&other) == left, "an ended namespace keeps its room")?;
    drop(other);
    check(
        ALL.load(Ordering::Relaxed) == 0,
        "some are counted for ever",
    )
}

/// A card that keeps the frames it is given to send.
struct Taker {
    offloads: Offloads,
    sent: IrqSpinLock<Vec<Frame>>,
}

impl Device for Taker {
    fn transmit(&self, frame: Frame) {
        self.sent.lock().push(frame);
    }

    fn offloads(&self) -> Offloads {
        self.offloads
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}
}

/// A router between a card in the network of [`ADDRESS`] and one in that of
/// [`Router::BEYOND`].
struct Router {
    near: Arc<Interface>,
    cards: [Arc<Taker>; 2],
    _net: NetNs,
}

impl Router {
    const BEYOND: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 1);
    const FAR: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 2);
    const DATA: usize = 1000;

    /// Its far card has `offloads` and the MTU `mtu`.
    fn new(offloads: Offloads, mtu: usize) -> Result<Router, &'static str> {
        let origin = config::Origin {
            port: 0,
            seq: 0,
            echo: false,
        };
        let net = NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace")?;
        let forwards = |draft: &mut config::Draft| {
            // A card with IPv6 sends frames of its own at any time, to see that
            // nobody else has its address and to find routers.
            draft.configure_v6(Whose::Default, V6::DisableIpv6, 1)?;
            draft.configure_v4(Whose::Default, V4::Forwarding, 1)?;
            draft.configure_v4(Whose::All, V4::Forwarding, 1)
        };
        net.change(forwards).map_err(|_| "it does not forward")?;
        let add = |offloads, address: Ipv4Addr, peer: Ipv4Addr, mtu| {
            let taker = Arc::new(Taker {
                offloads,
                sent: IrqSpinLock::new(Vec::new()),
            });
            let card = netdev::add_ethernet(taker.clone(), MAC, ETHERNET_MTU, ETHERNET_MTU);
            card.set_carrier(true);
            // The first one has the name that the second one gets as well.
            let card = links::relocate(&card, &net, Some(b"far"), origin)
                .map_err(|_| "it did not move")?;
            let changed = net.change(|draft| {
                draft.set_mtu(card.index, mtu)?;
                draft.set_flags(card.index, flags::UP)?;
                draft.configure_v4(Whose::Interface(card.index), V4::Forwarding, 1)?;
                let address = IpAddr::V4(address);
                draft.add_address(Address::permanent(card.index, card.name, address, 16))
            });
            changed.map_err(|_| "the card does not come up")?;
            let request = arp::Message {
                target_mac: Mac::default(),
                ..arp::Message::request(PEER_MAC, peer, address)
            };
            link::receive(
                &card.port,
                Payload::from_bytes(Bytes::from_vec(arp_frame(&request))),
                &vnet::Header::default(),
            );
            taker.sent.lock().clear();
            Ok::<_, &'static str>((card, taker))
        };
        let (near, first) = add(Offloads::default(), ADDRESS, PEER, ETHERNET_MTU)?;
        let (_, second) = add(offloads, Router::BEYOND, Router::FAR, mtu)?;
        Ok(Router {
            near,
            cards: [first, second],
            _net: net,
        })
    }

    /// `count` segments of a stream from the peer to the far end, as its card
    /// finds them in one poll.
    fn segments(count: usize) -> Vec<(Payload, vnet::Header)> {
        let segment = |index: usize| {
            let header = tcp::Header {
                src_port: 80,
                dst_port: 81,
                seq: (index * Router::DATA) as u32,
                ack: 1,
                flags: Flags::ACK,
                window: 500,
                ..tcp::Header::default()
            };
            let mut bytes = [0; tcp::MAX_HEADER];
            let length = header.emit(&mut bytes);
            let route = ip::Route {
                src: PEER.into(),
                dst: Router::FAR.into(),
                ttl: 64,
                tos: 0,
                dont_fragment: true,
                offload: false,
            };
            let data = Payload::from_bytes(Bytes::from_vec(vec![index as u8; Router::DATA]));
            let packet = ip::build(&route, ip::TCP, &bytes[..length], 16, data);
            let frame = frame(MAC, ethertype::IPV4, &packet.to_wire());
            (
                Payload::from_bytes(Bytes::from_vec(frame)),
                vnet::Header::default(),
            )
        };
        (0..count).map(segment).collect()
    }

    /// Has the near card receive `count` segments in one poll, or each in its own.
    fn receive(&self, count: usize, in_one: bool) {
        let found = Router::segments(count).into_iter();
        if in_one {
            return link::receive_all(&self.near, found);
        }
        for (frame, offload) in found {
            link::receive(&self.near, frame, &offload);
        }
    }

    /// The packets that card `index` was to send since the last look, as they
    /// are on the wire, and how many it was given.
    fn sent(&self, index: usize) -> Result<(Vec<Vec<u8>>, usize), &'static str> {
        let frames = core::mem::take(&mut *self.cards[index].sent.lock());
        let given = frames.len();
        let mut wire = Vec::new();
        for frame in frames {
            let packet = &frame.packet;
            check(
                packet.payload.pieces().len() <= PIECES,
                "a card has a packet in too many pieces",
            )?;
            let mss = packet.gso.map_or(usize::MAX / PIECES, usize::from);
            for mut packet in gso::segment(packet, mss).unwrap_or(vec![packet.clone()]) {
                gso::finish_checksum(&mut packet).map_err(|_| "a broken packet")?;
                wire.push(packet.to_wire());
            }
        }
        Ok((wire, given))
    }
}

/// The segments of a stream that this machine passes on leave as they do if
/// nobody merges them, to a card that cuts and to one that does not.
fn merged_segments_pass_through() -> TestResult {
    const COUNT: usize = 50;
    let cuts = Offloads {
        checksum: true,
        tso4: true,
        ..Offloads::default()
    };
    for (offloads, fewest) in [(Offloads::default(), COUNT), (cuts, COUNT.div_ceil(PIECES))] {
        let mut ways = Vec::new();
        for merges in [false, true] {
            let router = Router::new(offloads, ETHERNET_MTU)?;
            let before = router.near.stats();
            router.receive(COUNT, merges);
            let after = router.near.stats();
            let (wire, given) = router.sent(1)?;
            check(
                given == if merges { fewest } else { COUNT },
                "the card has another number of packets",
            )?;
            let bytes = after.rx_bytes - before.rx_bytes;
            ways.push((wire, after.rx_packets - before.rx_packets, bytes));
        }
        check(ways[0].0.len() == COUNT, "segments were lost")?;
        check(ways[0].0 == ways[1].0, "other segments leave if merged")?;
        check(
            (ways[0].1, ways[0].2) == (ways[1].1, ways[1].2),
            "the card counts merged packets",
        )?;
        check(ways[1].1 == COUNT as u64, "the card counts no frames")?;
    }
    Ok(())
}

/// The sender of segments that are too long for the way out hears the same as
/// if nobody merged them.
fn merged_segments_too_big() -> TestResult {
    let mut answers = Vec::new();
    for merges in [false, true] {
        let router = Router::new(Offloads::default(), Router::DATA)?;
        router.receive(4, merges);
        check(router.sent(1)?.1 == 0, "a segment left that is too long")?;
        let answer = router.sent(0)?.0.into_iter().next();
        answers.push(answer.ok_or("nobody told the sender")?);
    }
    check(answers[0] == answers[1], "the sender hears something else")
}

/// A card may go away while its poll hands on what it found.
fn card_leaves_with_segments() -> TestResult {
    const COUNT: usize = 40;
    let router = Router::new(Offloads::default(), ETHERNET_MTU)?;
    let port = router.near.port.clone();
    let found = Router::segments(COUNT).into_iter().enumerate();
    let found = found.map(|(index, frame)| {
        if index == COUNT / 2 {
            links::unplug(&port);
        }
        frame
    });
    link::receive_all(&port, found);
    check(router.sent(1)?.1 == 0, "a card that is gone received")?;
    check(
        port.stats().rx_packets > COUNT as u64,
        "frames were not counted",
    )
}
