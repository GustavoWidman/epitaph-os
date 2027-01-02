//! Network interfaces without a card: an Ethernet interface whose device
//! counts what it is asked to send, fed hostile frames and floods through
//! the receive path, and the configuration snapshot every CPU reads.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::{
    hint::black_box,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;
use buffer::Buffer;
use handover::parts::INITIAL;
use net::{
    bytes::{Checksum, PIECES},
    charge::{SendMemory, Sender},
    conf::{Whose, V4, V6},
    gso, ip,
    netlink::ifla_br,
    route::{
        protocol, table, Flow, Insert, Kind as RouteKind, Preference, Prefix, Route, Selector,
    },
    vnet,
    wire::{
        arp,
        ethernet::{self, ethertype, Mac},
        ipv4, ndp,
        protocol::UDP,
        tcp::{self, Flags},
    },
    Bytes, Packet, Payload,
};
use queue::Kind as QueueKind;
use spin::Once;

use super::{
    check,
    sched::{wake_beside_a_busy_thread, Join, MANY_ROUNDS},
    smp::{comes_within, only, PATIENCE},
    MostMemory, Test, TestResult,
};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    device,
    inet::{
        self,
        icmp::RawSocket,
        tcp::{Count, Data, SendFlags, TcpSocket},
        udp::RecvFlags,
        Asked, Family, Owner,
    },
    irq, kprintln, log,
    mm::{
        self,
        frame::{self, Purpose},
        PhysAddr,
    },
    namespace::{skip_inodes, Net, NetNs},
    netdev::{
        self,
        above::bridge_of,
        backlog, bridge, config,
        doorbell::{self, Bell},
        dummy, ethernet as link, flags, links, macvlan, neighbor, netlink,
        qdisc::{self, Outgoing, Pending},
        quiet::{self, Quiet},
        transmit, wireguard, Address, Device, Frame, Interface, Offloads, Port, Stats,
        ETHERNET_MTU, LOOPBACK,
    },
    percpu::{self, CpuSet},
    process::work,
    sched::{
        self,
        timer::{self, Expiry, TimerKey},
        WaitQueue,
    },
    smp,
    sync::IrqSpinLock,
    time::{self, skip},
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
    ("cards_without_memory", cards_without_memory),
    ("backlog_beside_a_program", backlog::flood_beside_a_program),
    ("slow_card_address", slow_card_address),
    ("bridge_refusals", bridge_refusals),
    ("pile_of_many_namespaces", pile_of_many_namespaces),
    ("many_follow_in_pieces", many_follow_in_pieces),
    ("failed_change_of_tunnel", failed_change_of_tunnel),
    ("last_hold_in_interrupt", last_hold_in_interrupt),
    ("all_end_before_work_is_held", all_end_before_work_is_held),
    ("last_snapshot_in_interrupt", last_snapshot_in_interrupt),
    ("numbers_do_not_repeat", numbers_do_not_repeat),
    ("told_once_of_a_cut_packet", told_once_of_a_cut_packet),
    ("hops_leave_the_task", hops_leave_the_task),
    ("cards_leave_their_thread", cards_leave_their_thread),
    ("cards_gather_wakeups", cards_gather_wakeups),
    ("bytes_before_tunnels", bytes_before_tunnels),
    ("closed_connections_limits", closed_connections_limits),
    ("echo_beside_many_sockets", echo_beside_many_sockets),
    ("merged_segments_pass_through", merged_segments_pass_through),
    ("merged_segments_too_big", merged_segments_too_big),
    ("card_leaves_with_segments", card_leaves_with_segments),
    ("sender_goes_first", sender_goes_first),
    ("segments_leave_in_order", segments_leave_in_order),
    ("order_on_two_cpus", order_on_two_cpus),
    ("turn_of_a_task_is_bounded", turn_of_a_task_is_bounded),
    (
        "turn_of_an_interrupt_is_bounded",
        turn_of_an_interrupt_is_bounded,
    ),
    ("turn_ends_without_a_route", turn_ends_without_a_route),
    ("turn_of_a_dropped_queue_ends", turn_of_a_dropped_queue_ends),
    ("acknowledgments_that_wait", acknowledgments_that_wait),
    ("reset_leaves_last", reset_leaves_last),
    ("connection_keeps_its_queue", connection_keeps_its_queue),
    ("card_comes_up_with_queues", card_comes_up_with_queues),
    ("full_pair_stays_full", full_pair_stays_full),
    ("quiet_lets_nothing_pass", quiet_lets_nothing_pass),
    ("quiet_waits_for_work", quiet_waits_for_work),
    ("quiet_comes_in_a_flood", quiet_comes_in_a_flood),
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

/// A card at whose other end a machine sends a broadcast to `to` for each that
/// leaves by it.
struct Answered {
    to: Arc<Port>,
}

impl Device for Answered {
    fn transmit(&self, sent: Frame) {
        if sent.header.ethertype == ethertype::IPV4 {
            let answer = frame(Mac::BROADCAST, ethertype::IPV4, &[0; 64]);
            let packet = Payload::from_bytes(Bytes::copy_from(&answer));
            link::receive(&self.to, packet, &vnet::Header::default());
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
        let packet = Packet::new(
            &[0x45; 20],
            Payload::from_bytes(body.clone()),
            Checksum::Unchecked,
        );
        for _ in 0..4 {
            neighbor::resolve(interface, target, &mut packet.clone(), 0);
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
        preference: Preference::default(),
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

/// A connection inside this machine that is full has no room either once the
/// configuration of the network is another.
fn full_pair_stays_full() -> TestResult {
    let new = || {
        TcpSocket::opened(
            Family::V4,
            Owner::default(),
            NetNs::INITIAL,
            Arc::default(),
            None,
        )
    };
    let (listener, client) = (new(), new());
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    listener.bind(any).map_err(|_| "no port")?;
    listener.listen(1).map_err(|_| "it does not listen")?;
    client
        .connect(listener.local_address(), false)
        .map_err(|_| "it does not connect")?;
    let is_empty = client.is_caught_up();
    let bytes = vec![7; 1 << 16];
    let send = || client.send(Data::Slice(&bytes), SendFlags::default(), true);
    while send().is_ok() {}
    let is_full = !client.is_caught_up();
    let length = {
        let config = Net::INITIAL.config();
        config.link(LOOPBACK).map_or(0, |lo| lo.queue_len)
    };
    let change = move |length| {
        let changed = Net::INITIAL.change(|draft| draft.set_queue_len(LOOPBACK, length));
        changed.is_ok()
    };
    let stays_full = [length + 1, length].map(|length| change(length) && !client.is_caught_up());
    let looked = stays_full_meanwhile(&client, move |at| change(length + at % 2));
    client.release();
    listener.release();
    check(is_empty, "a new connection has no room")?;
    check(is_full, "a full connection has room")?;
    check(stays_full == [true; 2], "it has room once `lo` is another")?;
    looked
}

/// The same while another CPU makes one change after another.
fn stays_full_meanwhile(
    client: &Arc<TcpSocket>,
    change: impl Fn(u32) -> bool + Send + 'static,
) -> TestResult {
    if percpu::online().len() < 2 {
        return Ok(());
    }
    let (join, is_over) = (Join::new(), Arc::new(AtomicBool::new(false)));
    let (tell, client) = (is_over.clone(), client.clone());
    join.spawn_on(CpuSet(1 << 1), move || {
        // An even count, so that the last one takes the first one back.
        let all_done = (1..=10_000).all(change);
        tell.store(true, Ordering::Release);
        check(all_done, "`lo` takes no other queue")
    })?;
    let looked = join.spawn_on(CpuSet(1), move || {
        let mut had_room = 0;
        while !is_over.load(Ordering::Acquire) {
            had_room += u32::from(client.is_caught_up());
            sched::reschedule_if_needed();
        }
        check(had_room == 0, "it has room while the network changes")
    });
    join.wait(1 + usize::from(looked.is_ok()))?;
    looked.map(drop)
}

/// While the network is quiet nothing comes to a socket, and nobody sees
/// another interface. What was sent meanwhile comes right after it, and not with
/// the next timeout.
fn quiet_lets_nothing_pass() -> TestResult {
    /// A segment goes out again after 0.2, 0.4, 0.8, 1.6 and 3.2 s.
    const QUIET: Duration = Duration::from_millis(1700);
    const SOON: Duration = Duration::from_secs(1);
    let new = || {
        TcpSocket::opened(
            Family::V4,
            Owner::default(),
            NetNs::INITIAL,
            Arc::default(),
            None,
        )
    };
    let (listener, client) = (new(), new());
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    listener.bind(any).map_err(|_| "no port")?;
    listener.listen(1).map_err(|_| "it does not listen")?;
    let to = listener.local_address();
    client
        .connect(to, false)
        .map_err(|_| "it does not connect")?;
    // Nobody has to accept a connection for its bytes to come there.
    let is_under_way = || client.queued(inet::Held::Sent) == Ok(100);
    let send = || client.send(Data::Slice(&[7; 100]), SendFlags::default(), true);
    let shown = || {
        let config = Net::INITIAL.config();
        config.link(LOOPBACK).map(|lo| (lo.is_up(), lo.all_flags()))
    };
    let before = shown();
    let quiet = Quiet::begin()?;
    check(shown() == before, "`lo` looks like another")?;
    check(send() == Ok(100), "the connection took no data")?;
    {
        let _skips = skip::idle_time();
        sched::sleep(QUIET);
    }
    check(is_under_way(), "a segment came through")?;
    drop(quiet);
    let from = time::now();
    check(shown() == before, "`lo` is another after it")?;
    let came = comes_soon(|| client.queued(inet::Held::Sent) == Ok(0));
    let took = time::now().saturating_duration_since(from);
    client.release();
    listener.release();
    check(came, "the segment never came")?;
    check(took < SOON, "the segment came with a timeout")
}

/// The network is quiet once nobody works with an earlier configuration, of
/// whatever age, and goes on if that does not come about.
fn quiet_waits_for_work() -> TestResult {
    let is_open = || {
        let config = Net::INITIAL.config();
        config.link(LOOPBACK).is_some_and(config::Link::is_open)
    };
    let held = Net::INITIAL.config();
    let length = held.link(LOOPBACK).map_or(0, |lo| lo.queue_len);
    // It is no longer the last one.
    for length in [length + 1, length] {
        Net::INITIAL
            .change(|draft| draft.set_queue_len(LOOPBACK, length))
            .map_err(|_| "`lo` does not change")?;
    }
    check(Quiet::begin().is_err(), "it did not wait for who works")?;
    check(is_open(), "it stays quiet after a failure")?;
    let join = Join::new();
    join.spawn(move || {
        sched::sleep(Duration::from_millis(10));
        drop(held);
        Ok(())
    })?;
    let quiet = Quiet::begin()?;
    check(!is_open(), "a packet may pass")?;
    drop(quiet);
    check(is_open(), "it stays quiet")?;
    join.wait(1)
}

/// The network comes to rest while another machine sends without an end, and
/// more than a CPU can pass on, so that packets always wait in this one. It
/// does not while they go round in a loop.
fn quiet_comes_in_a_flood() -> TestResult {
    /// More than a CPU passes on before it lets others run.
    const AT_ONCE: usize = 512;
    /// So many that a CPU passes them on in tens of turns, each of which waits
    /// for that of the flood.
    const WAITING: u32 = 10_000;
    let wire = Arc::new(Wire {
        replies: AtomicUsize::new(0),
    });
    let card = netdev::add_ethernet(wire, MAC, ETHERNET_MTU, ETHERNET_MTU);
    // Through a bridge with both, a packet that came in brings the next one, so
    // some always wait, whoever has the CPU.
    let answered = Arc::new(Answered {
        to: card.port.clone(),
    });
    let way_out = netdev::add_ethernet(answered, MAC, ETHERNET_MTU, ETHERNET_MTU);
    let wanted = || links::Wanted {
        mac: MAC,
        ..links::Wanted::default()
    };
    let up = |index| {
        Net::INITIAL
            .change(|draft| draft.set_flags(index, flags::UP))
            .map_err(|_| "an interface does not come up")
    };
    let bridge = links::add(&Net::INITIAL, &bridge::port(false), &wanted(), None);
    let bridge = bridge.map_err(|_| "no bridge")?;
    for card in [&card, &way_out] {
        card.set_carrier(true);
        links::enslave(card, &bridge).map_err(|_| "it takes no card")?;
        up(card.index)?;
    }
    up(bridge.index)?;
    let limit = qdisc::BACKLOG.swap(WAITING, Ordering::Relaxed);
    let is_over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let online = percpu::online();
    for cpu in online.iter() {
        let (is_over, port) = (is_over.clone(), card.port.clone());
        join.spawn_on(CpuSet(1 << cpu), move || {
            let sent = frame(Mac::BROADCAST, ethertype::IPV4, &[0; 64]);
            while !is_over.load(Ordering::Relaxed) {
                for _ in 0..AT_ONCE {
                    let packet = Payload::from_bytes(Bytes::copy_from(&sent));
                    link::receive(&port, packet, &vnet::Header::default());
                }
                sched::reschedule_if_needed();
            }
            Ok(())
        })?;
    }
    // A bridge passes a packet on at once while none waits. In a loop they pile
    // up, and once it is gone the flood alone has to keep them waiting.
    let stay = links::add_veth((&Net::INITIAL, wanted()), (&Net::INITIAL, wanted()), NOBODY)
        .map_err(|_| "no veth")
        .and_then(|one| {
            let other = one.port.peer().and_then(|port| port.interface());
            let other = other.ok_or("a veth without a peer")?;
            for end in [&one, &other] {
                links::enslave(end, &bridge).map_err(|_| "it takes no veth")?;
                up(end.index)?;
            }
            sched::sleep(Duration::from_millis(20));
            let refused = Quiet::begin().map(drop);
            links::delete(&one, None).map_err(|_| "the veth does not go")?;
            match refused {
                Err(quiet::LOOP) => {}
                Err(other) => return Err(other),
                Ok(()) => return Err("it rests with packets in a loop"),
            }
            let end = time::now() + Duration::from_millis(20);
            while time::now() < end {
                check(quiet::under_way() > 0, "the flood is too weak")?;
                sched::sleep(Duration::from_micros(20));
            }
            Ok(())
        });
    let rests = stay.and_then(|()| Quiet::begin().map(drop));
    is_over.store(true, Ordering::Relaxed);
    qdisc::BACKLOG.store(limit, Ordering::Relaxed);
    join.wait(online.len())?;
    let is_gone = links::delete(&bridge, None).is_ok();
    links::unplug(&card.port);
    links::unplug(&way_out.port);
    rests?;
    check(is_gone, "the bridge does not go")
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

/// How the addresses of the cards begin that the machine has for this.
const CARDS: [u8; 5] = [0x52, 0x54, 0, 0x12, 0x34];

/// Has the card of `port` ask the gateway for its address, and to send as many
/// bytes back as fill most of a frame.
fn ask(port: &Port) {
    const BYTES: usize = 1200;
    const ECHO: u8 = 8;
    const ICMP: u8 = 1;
    let mac = port.permanent_mac().unwrap_or(Mac::ZERO);
    let (own, gateway) = (Ipv4Addr::new(10, 0, 2, 15), Ipv4Addr::new(10, 0, 2, 2));
    let mut body = [0; arp::LEN];
    arp::Message::request(mac, own, gateway).emit(&mut body);

    let mut ping = vec![0; 20 + 8 + BYTES];
    let length = ping.len() as u16;
    let (ip, icmp) = ping.split_at_mut(20);
    (ip[0], ip[8], ip[9]) = (0x45, 64, ICMP);
    ip[2..4].copy_from_slice(&length.to_be_bytes());
    ip[12..16].copy_from_slice(&own.octets());
    ip[16..].copy_from_slice(&gateway.octets());
    let sum = net::checksum::of(ip);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    icmp[0] = ECHO;
    let sum = net::checksum::of(icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());

    let (head, data) = ping.split_at(28);
    let data = Payload::from_bytes(Bytes::copy_from(data));
    let frames = [
        (ethertype::ARP, &body[..], Payload::new()),
        (ethertype::IPV4, head, data),
    ];
    for (what, head, data) in frames {
        let packet = Packet::new(head, data, Checksum::Unchecked);
        let header = ethernet::Header::new(Mac::BROADCAST, mac, what);
        if let Some(device) = port.device() {
            device.transmit(Frame::new(header, packet));
        }
    }
}

/// The memory that a test holds for the kernel to have none for packets.
pub(super) struct Shortage {
    most: Option<MostMemory>,
    frames: Vec<PhysAddr>,
}

impl Shortage {
    pub(super) fn new() -> Shortage {
        let pages = mm::stats().total_bytes as usize / mm::PAGE_SIZE;
        Shortage {
            most: None,
            frames: Vec::with_capacity(pages),
        }
    }

    /// Takes all that there is, with what came back since.
    pub(super) fn take(&mut self) {
        self.most.get_or_insert_with(MostMemory::take);
        while let Some(frame) = frame::alloc_frame(Purpose::Spare) {
            self.frames.push(frame);
        }
    }
}

impl Drop for Shortage {
    fn drop(&mut self) {
        for frame in self.frames.drain(..) {
            frame::free_frames(frame, 0);
        }
    }
}

/// Every card of the machine receives again once there is memory for packets,
/// after it had none left to receive into. Nobody has to help it, and what the
/// kernel cannot do without it gets all the while.
fn cards_without_memory() -> TestResult {
    /// How many it is asked to receive at a time.
    const FRAMES: usize = 32;
    let cards: Vec<_> = {
        let config = Net::INITIAL.config();
        let links = config.links.iter();
        let links = links.filter(|link| {
            let mac = link.interface.port.permanent_mac();
            mac.is_some_and(|mac| mac.0.starts_with(&CARDS))
        });
        links.map(|link| link.interface.clone()).collect()
    };
    check(cards.len() == 5, "the machine lacks a card")?;
    for card in &cards {
        let up = Net::INITIAL.change(|draft| draft.set_flags(card.index, flags::UP));
        up.map_err(|_| "a card does not come up")?;
    }
    let received = |card: &Arc<Interface>| card.port.stats().rx_packets;
    let is_answered = |card: &Arc<Interface>| {
        let before = received(card);
        comes_soon(|| {
            ask(&card.port);
            sched::sleep(Duration::from_millis(5));
            received(card) != before
        })
    };
    let all_answer = || match cards.iter().find(|card| !is_answered(card)) {
        Some(card) => {
            kprintln!("{} {:?}", card.name, card.port.stats());
            Err("a card receives nothing")
        }
        None => Ok(()),
    };
    all_answer()?;
    let mut shortage = Shortage::new();
    // In the end each card has no buffer left, or else drops all that it gets.
    let is_starved = |card: &Arc<Interface>, before: &Stats| {
        let now = card.port.stats();
        let left = card.port.device().and_then(|card| card.receive_buffers());
        let is_out = left.map_or(now.rx_errors > before.rx_errors, |left| left == 0);
        is_out && now.rx_packets == before.rx_packets
    };
    let deadline = time::now() + Duration::from_secs(10);
    loop {
        let before: Vec<_> = cards.iter().map(|card| card.port.stats()).collect();
        for _ in 0..FRAMES {
            cards.iter().for_each(|card| ask(&card.port));
            sched::sleep(Duration::from_micros(200));
        }
        sched::sleep(Duration::from_millis(10));
        shortage.take();
        let mut all = cards.iter().zip(&before);
        let Some((card, _)) = all.find(|(card, before)| !is_starved(card, before)) else {
            break;
        };
        if time::now() >= deadline {
            let left = card.port.device().and_then(|card| card.receive_buffers());
            kprintln!("{} {left:?} {:?}", card.name, card.port.stats());
            return Err("a card receives without memory for packets");
        }
    }
    // What the kernel used and gave back is not for packets either.
    let is_kept = || {
        shortage.take();
        let used = Vec::<u8>::new().try_reserve_exact(1500);
        used.is_ok() && Buffer::try_new(1500).is_none()
    };
    check(comes_soon(is_kept), "packets have memory of the kernel's")?;
    drop(shortage);
    all_answer()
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
pub(super) fn comes_soon(mut done: impl FnMut() -> bool) -> bool {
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

/// Who changes an interface that many follow has a few follow in one go, and
/// the others follow before the request is over.
fn many_follow_in_pieces() -> TestResult {
    const COUNT: u16 = 3000;
    const MTU: usize = 1400;
    let net = NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace")?;
    let add = |port: &Arc<Port>, mac| {
        let wanted = links::Wanted {
            mac,
            ..links::Wanted::default()
        };
        links::add(&net, port, &wanted, None).map_err(|_| "no interface")
    };
    let lower = dummy::port();
    let index = add(&lower, MAC)?.index;
    for number in 0..COUNT {
        let [high, low] = number.to_be_bytes();
        let port = macvlan::port(&lower, macvlan::mode::PRIVATE);
        add(&port, Mac([0x02, 0, 0, 1, high, low]))?;
    }
    let begin = time::now();
    let at_once = net.between_sweeps(|| {
        let changed = net.change(|draft| draft.set_mtu(index, MTU));
        changed.map(|()| time::now().saturating_duration_since(begin))
    });
    let at_once = at_once.map_err(|_| "the MTU stays")?;
    let whole = time::now().saturating_duration_since(begin);
    let config = net.config();
    let mut links = config.links.iter().filter(|link| link.index() != LOOPBACK);
    check(links.all(|link| link.mtu == MTU), "one does not follow")?;
    log!(Info, "one piece of {at_once:?}, all in {whole:?}");
    check(at_once * 3 < whole, "nearly all follow in one go")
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
pub(super) fn wait_for_work() -> TestResult {
    struct Marker(AtomicBool, WaitQueue, work::Place);

    impl work::Work for Marker {
        fn run(self: Arc<Self>, _: work::By) {
            self.0.store(true, Ordering::Release);
            self.1.wake_one();
        }

        fn place(&self) -> Pin<&work::Place> {
            // SAFETY: the marker is made in an `Arc`, which it never leaves.
            unsafe { Pin::new_unchecked(&self.2) }
        }
    }

    let marker = Arc::new(Marker(
        AtomicBool::new(false),
        WaitQueue::new(),
        work::Place::new(),
    ));
    work::orphan(marker.clone());
    // Only work that is stuck takes longer. An emulated machine needs 2 s to
    // take 2000 interfaces down.
    let deadline = time::now() + Duration::from_secs(10);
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
    let before = ENDS.load(Ordering::Acquire);
    WATCHED.store(net.origin.inode, Ordering::Release);
    drop_in_interrupt(net)?;
    check(
        ENDS.load(Ordering::Acquire) == before + 1,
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

/// The next kernel starts while the worker is held, and waits for namespaces
/// that nobody has any more.
fn all_end_before_work_is_held() -> TestResult {
    const MANY: usize = 50;
    work::start_orphans();
    let mut nets = Vec::new();
    for _ in 0..MANY {
        nets.push(NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace")?);
    }
    let before = ENDS.load(Ordering::Acquire);
    let last = nets.last().map_or(0, |net| net.origin.inode);
    WATCHED.store(last, Ordering::Release);
    drop(nets);
    let held = work::hold_orphans(time::now() + Duration::from_secs(5));
    let ends = ENDS.load(Ordering::Acquire) - before;
    check(held.is_some(), "the work does not end")?;
    check(ends == 1, "a namespace waits for work that is held")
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
        if !self.bell.get().is_some_and(|bell| bell.waits(0)) {
            self.ring(0);
        }
    }

    fn ring(&self, _queue: usize) {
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

/// A card that sends nothing, and counts the ARP messages that it was given on
/// the interrupt stack and on that of a task, and those after which an IPI to
/// another CPU waited.
#[derive(Default)]
struct Standing {
    interrupt: AtomicUsize,
    task: AtomicUsize,
    gathered: AtomicUsize,
}

impl Device for Standing {
    fn transmit(&self, frame: Frame) {
        let messages = match irq::on_stack() {
            true => &self.interrupt,
            false => &self.task,
        };
        let is_counted = frame.header.ethertype == ethertype::ARP;
        messages.fetch_add(usize::from(is_counted), Ordering::Relaxed);
        let me = percpu::this().id;
        if let Some(other) = percpu::online().iter().find(|&id| id != me) {
            // As if it woke a program there.
            smp::kick(percpu::get(other).expect("a CPU that is up has a block"));
            let waits = smp::has_waiting_kicks();
            self.gathered
                .fetch_add(usize::from(waits), Ordering::Relaxed);
        }
    }

    fn offloads(&self) -> Offloads {
        Offloads::default()
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}
}

impl Standing {
    /// One that is up, with an address of its own.
    fn new() -> Result<(Arc<Standing>, Arc<Interface>), &'static str> {
        let device = Arc::new(Standing::default());
        let card = netdev::add_ethernet(device.clone(), MAC, ETHERNET_MTU, ETHERNET_MTU);
        card.set_carrier(true);
        let address = IpAddr::V4(Standing::ADDRESS);
        let changed = Net::INITIAL.change(|draft| {
            draft.set_flags(card.index, flags::UP)?;
            draft.add_address(Address::permanent(card.index, card.name, address, 24))
        });
        changed.map_err(|_| "the card does not come up")?;
        Ok((device, card))
    }

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

    fn counts(&self) -> [usize; 2] {
        [&self.interrupt, &self.task].map(|count| count.load(Ordering::Relaxed))
    }
}

/// Has `work` find less of the stack free than a frame needs to go on at once.
#[inline(never)]
fn far_down(work: impl FnOnce()) {
    let above = [0u8; 24 << 10];
    black_box(&above);
    work();
    black_box(&above);
}

/// What a task sends by a lower interface goes on on the interrupt stack, also
/// after a frame that came with little of that free and found the queue full.
fn hops_leave_the_task() -> TestResult {
    let (device, card) = Standing::new()?;
    let send = || {
        let header = ethernet::Header::new(PEER_MAC, MAC, ethertype::ARP);
        let payload = Payload::from_bytes(Bytes::from_vec(vec![0; 28]));
        backlog::send(&card.port, Frame::new(header, Packet::from_pieces(payload)));
    };
    let (before, limit) = (device.counts(), qdisc::BACKLOG.swap(0, Ordering::Relaxed));
    irq::with_room(|| far_down(send));
    qdisc::BACKLOG.store(limit, Ordering::Relaxed);
    check(device.counts() == before, "a full queue took a frame")?;
    send();
    let [interrupt, task] = device.counts();
    check(task == before[1], "a frame went on on the stack of a task")?;
    check(interrupt == before[0] + 1, "a frame did not go on")
}

/// Frames that are charged to nobody wait for tunnels up to a number of bytes,
/// and those of a socket here up to its send buffer.
fn bytes_before_tunnels() -> TestResult {
    const COUNT: usize = 100;
    const LENGTH: usize = 64 << 10;
    const MOST: usize = (4 << 20) / LENGTH;
    let (_, card) = Standing::new()?;
    let data = Bytes::from_vec(vec![0; LENGTH]);
    let memory = SendMemory::new(Weak::<Unasked>::new());
    let dropped = || card.port.stats().tx_dropped;
    for (is_charged, most) in [(false, MOST), (true, COUNT)] {
        let before = dropped();
        irq::with_room(|| {
            far_down(|| {
                for _ in 0..COUNT {
                    let header = ethernet::Header::new(PEER_MAC, MAC, ethertype::ARP);
                    let mut packet = Packet::from_pieces(Payload::from_bytes(data.clone()));
                    packet.charge = is_charged.then(|| memory.charge(LENGTH));
                    backlog::wrap(&card.port, Frame::new(header, packet));
                }
            })
        });
        let lost = (dropped() - before) as usize;
        check(lost == COUNT - most, "another number of frames may wait")?;
        // The CPU's thread takes them out.
        sched::sleep(Duration::from_millis(50));
    }
    check(memory.taken() == 0, "frames still wait")
}

/// A sender that never waits for room.
struct Unasked;

impl Sender for Unasked {
    fn has_room(self: Arc<Self>) {}
}

/// What the thread of a card found goes up and is answered on the interrupt
/// stack, one frame alone and many that may be merged.
fn cards_leave_their_thread() -> TestResult {
    let (device, card) = Standing::new()?;
    let request = arp::Message::request(PEER_MAC, Standing::PEER, Standing::ADDRESS);
    let frame = arp_frame(&request);
    for count in [1, 3] {
        let before = device.counts();
        let found = (0..count).map(|_| {
            let frame = Payload::from_bytes(Bytes::copy_from(&frame));
            (frame, vnet::Header::default())
        });
        link::receive_all(&card.port, found);
        let [interrupt, task] = device.counts();
        check(task == before[1], "a frame went up on the stack of a task")?;
        check(interrupt == before[0] + count, "a frame has no answer")?;
    }
    Ok(())
}

/// What a card found in one go tells another CPU once of all that it woke there,
/// when the last frame is through. A CPU that watches for word is told at once
/// and gets no IPI, so one is kept busy.
fn cards_gather_wakeups() -> TestResult {
    let (device, card) = Standing::new()?;
    super::smp::beside_a_busy_cpu(move |_| {
        const FRAMES: usize = 8;
        let request = arp::Message::request(PEER_MAC, Standing::PEER, Standing::ADDRESS);
        let frame = arp_frame(&request);
        let found = (0..FRAMES).map(|_| {
            let frame = Payload::from_bytes(Bytes::copy_from(&frame));
            (frame, vnet::Header::default())
        });
        // No interrupt sends them earlier.
        let enabled = CurrentArch::cpu().disable_interrupts();
        link::receive_all(&card.port, found);
        let is_over = !smp::has_waiting_kicks();
        CurrentArch::cpu().restore_interrupts(enabled);
        let gathered = device.gathered.load(Ordering::Relaxed);
        check(gathered == FRAMES, "a frame sent an IPI of its own")?;
        check(is_over, "an IPI waits after the last frame")
    })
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

/// How long the quickest of some ping sockets takes to get an ident, send and
/// see the reply, in a namespace with `count` others and as many raw sockets of
/// another protocol.
fn echo_beside(count: usize) -> Result<Duration, &'static str> {
    const ROUNDS: usize = 50;
    const OTHER: u8 = 200;
    const ECHO: [u8; 8] = [8, 0, 0, 0, 0, 0, 0, 1];
    let net = NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace")?;
    let _ = net.change(|draft| draft.set_flags(LOOPBACK, flags::UP));
    let here = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
    let open = |protocol, ping| {
        let (owner, group) = (Owner::default(), Arc::default());
        RawSocket::opened(Family::V4, protocol, ping, owner, net.clone(), group, None)
    };
    let (ping, raw) = (|| open(ip::ICMP, true), || open(OTHER, false));
    let others = (0..count).map(|_| {
        sched::reschedule_if_needed();
        let named = ping()?;
        named.bind(here)?;
        Ok([named, raw()?])
    });
    let others: Result<Vec<_>, Errno> = others.collect();
    let _others = others.map_err(|_| "there are not that many sockets")?;
    let mut best = Duration::MAX;
    for _ in 0..ROUNDS {
        let socket = ping().map_err(|_| "no ping socket")?;
        let mut reply = [0; ECHO.len()];
        let from = time::now();
        let sent = socket.send(&ECHO, Some(here), &Asked::default(), true);
        let got = socket.recv(reply.len(), RecvFlags::default(), true, &mut |bytes| {
            reply[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        });
        best = best.min(time::now().saturating_duration_since(from));
        check(sent.is_ok() && got.is_ok(), "a ping has no reply")?;
        let ident = socket.ident().to_be_bytes();
        check(reply[0] == 0 && reply[4..6] == ident, "another's reply")?;
    }
    Ok(best)
}

/// What a ping takes does not grow with the sockets that others have open.
fn echo_beside_many_sockets() -> TestResult {
    const MANY: usize = 4000;
    let (alone, beside) = (echo_beside(0)?, echo_beside(MANY)?);
    if beside > alone * 3 {
        log!(Error, "ktest: {alone:?} alone and {beside:?} beside {MANY}");
        return Err("other sockets make a ping slow");
    }
    Ok(())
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

/// A card may go away while its poll hands on what it found. A thread on another
/// CPU takes it away, as that may have to wait, which a poll cannot.
fn card_leaves_with_segments() -> TestResult {
    const COUNT: usize = 40;
    // Neither thread sleeps while it waits for the other.
    let comes = |flag: &AtomicBool| comes_within(PATIENCE, || flag.load(Ordering::Acquire));
    let router = Router::new(Offloads::default(), ETHERNET_MTU)?;
    let port = router.near.port.clone();
    let join = Join::new();
    let mut online = percpu::online().iter().map(only);
    let (one, two) = (online.next().ok_or("no CPU is up")?, online.next());
    let flag = || Arc::new(AtomicBool::new(false));
    let (is_ready, is_due, is_gone) = (flag(), flag(), flag());
    if let Some(two) = two {
        let port = port.clone();
        let (ready, due, gone) = (is_ready.clone(), is_due.clone(), is_gone.clone());
        join.spawn_on(two, move || {
            let mut has_come = false;
            // From here on it waits for nobody else, who might need the CPU of
            // the poll.
            links::unplug_after(&port, || {
                ready.store(true, Ordering::Release);
                // An IPI to wake it would go out only after the poll.
                has_come = comes(&due);
            });
            gone.store(true, Ordering::Release);
            check(has_come, "the poll did not come to the middle")
        })?;
    }
    let polled = port.clone();
    join.spawn_on(one, move || {
        let port = polled;
        check(
            two.is_none() || comes(&is_ready),
            "the other thread is not ready",
        )?;
        let mut has_left = true;
        let found = Router::segments(COUNT).into_iter().enumerate();
        let found = found.map(|(index, frame)| {
            if index == COUNT / 2 {
                is_due.store(true, Ordering::Release);
                match two {
                    Some(_) => has_left = comes(&is_gone),
                    // A poll holds no IPIs back on the only CPU.
                    None => links::unplug(&port),
                }
            }
            frame
        });
        link::receive_all(&port, found);
        check(has_left, "the card did not go away beside its poll")
    })?;
    join.wait(1 + usize::from(two.is_some()))?;
    check(router.sent(1)?.1 == 0, "a card that is gone received")?;
    check(
        port.stats().rx_packets > COUNT as u64,
        "frames were not counted",
    )
}

/// How long the segments of a [`Talk`] are.
const MSS: usize = 1000;
/// Linux's initial window, in segments.
const WINDOW: usize = 10;

/// A segment that a connection sent.
#[derive(Clone)]
struct Sent {
    header: tcp::Header,
    length: usize,
}

impl Sent {
    fn end(&self) -> u32 {
        self.header.seq.wrapping_add(self.length as u32)
    }
}

/// Has the peer send `length` bytes at `seq` of its own data to the connection
/// that sent `to`, and acknowledge `ack`.
fn say(port: &Port, to: &tcp::Header, flags: Flags, ack: u32, seq: u32, length: usize) {
    let options = tcp::Options {
        mss: flags.has(Flags::SYN).then_some(MSS as u16),
        ..tcp::Options::default()
    };
    let header = tcp::Header {
        src_port: to.dst_port,
        dst_port: to.src_port,
        seq,
        ack,
        flags,
        window: u16::MAX,
        options,
        ..tcp::Header::default()
    };
    let mut bytes = [0; tcp::MAX_HEADER];
    let front = header.emit(&mut bytes);
    let route = ip::Route {
        src: PEER.into(),
        dst: ADDRESS.into(),
        ttl: 64,
        tos: 0,
        dont_fragment: true,
        offload: false,
    };
    let data = Payload::from_bytes(Bytes::copy_from(&vec![7; length]));
    let packet = ip::build(&route, ip::TCP, &bytes[..front], 16, data);
    receive_on(port, &frame(MAC, ethertype::IPV4, &packet.to_wire()));
}

fn receive_on(port: &Port, frame: &[u8]) {
    let frame = Payload::from_bytes(Bytes::copy_from(frame));
    link::receive(port, frame, &vnet::Header::default());
}

/// The TCP segment in a frame that leaves.
fn segment_in(frame: &Frame) -> Option<Sent> {
    let packet = frame.packet.to_wire();
    if frame.header.ethertype != ethertype::IPV4 || packet[9] != ip::TCP {
        return None;
    }
    let segment = &packet[ipv4::HEADER..];
    let header = tcp::Header::parse(segment, segment.len()).ok()?;
    let length = segment.len() - header.header_len;
    Some(Sent { header, length })
}

type Answer = Box<dyn Fn(&Peer, &Sent) + Send + Sync>;

/// A card with a peer behind it that takes a connection. It is given each
/// segment with data while its sender still delivers, as an interrupt between
/// two of them is.
struct Peer {
    port: Once<Arc<Port>>,
    sent: IrqSpinLock<Vec<Sent>>,
    on_data: Answer,
}

impl Peer {
    fn acknowledge(&self, sent: &Sent) {
        self.say(&sent.header, Flags::ACK, sent.end(), 1, 0);
    }

    fn say(&self, to: &tcp::Header, flags: Flags, ack: u32, seq: u32, length: usize) {
        if let Some(port) = self.port.get() {
            say(port, to, flags, ack, seq, length);
        }
    }

    /// The segments with data, how many bytes they have together and whether
    /// each begins where one before it ended, or earlier.
    fn data(&self) -> (Vec<Sent>, usize, bool) {
        let mut data = self.sent.lock().clone();
        data.retain(|sent| sent.length > 0);
        let Some(first) = data.first().map(|sent| sent.header.seq) else {
            return (data, 0, true);
        };
        let (mut end, mut in_order) = (0, true);
        for sent in &data {
            in_order &= sent.header.seq.wrapping_sub(first) as usize <= end;
            end = end.max(sent.end().wrapping_sub(first) as usize);
        }
        (data, end, in_order)
    }
}

impl Device for Peer {
    fn transmit(&self, frame: Frame) {
        let Some(sent) = segment_in(&frame) else {
            return;
        };
        if sent.header.flags.has(Flags::SYN) {
            let ack = sent.header.seq.wrapping_add(1);
            return self.say(&sent.header, Flags::SYN | Flags::ACK, ack, 0, 0);
        }
        self.sent.lock().push(sent.clone());
        if sent.length > 0 {
            (self.on_data)(self, &sent);
        }
    }

    fn offloads(&self) -> Offloads {
        Offloads::default()
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}
}

/// A connection over a card with a peer behind it.
struct Talk<D> {
    peer: Arc<D>,
    port: Arc<Port>,
    net: NetNs,
    index: u32,
    socket: Arc<TcpSocket>,
}

impl Talk<Peer> {
    fn new(on_data: Answer) -> Result<Talk<Peer>, &'static str> {
        let peer = Arc::new(Peer {
            port: Once::new(),
            sent: IrqSpinLock::new(Vec::new()),
            on_data,
        });
        let talk = Talk::over(peer)?;
        talk.peer.port.call_once(|| talk.port.clone());
        talk.connect();
        Ok(talk)
    }
}

impl<D: Device + 'static> Talk<D> {
    /// A socket that may connect over the card `peer`.
    fn over(peer: Arc<D>) -> Result<Talk<D>, &'static str> {
        let card = netdev::add_ethernet(peer.clone(), MAC, ETHERNET_MTU, ETHERNET_MTU);
        card.set_carrier(true);
        let origin = config::Origin {
            port: 0,
            seq: 0,
            echo: false,
        };
        let net = NetNs::new(&cred::Cred::root()).map_err(|_| "no new namespace")?;
        let moved = links::relocate(&card, &net, None, origin).map_err(|_| "it did not move")?;
        net.change(|draft| {
            draft.add_address(Address::permanent(
                moved.index,
                moved.name,
                IpAddr::V4(ADDRESS),
                16,
            ))
        })
        .map_err(|_| "the card takes no address")?;
        let (owner, group) = (Owner::default(), Arc::default());
        let socket = TcpSocket::opened(Family::V4, owner, net.clone(), group, None);
        let talk = Talk {
            peer,
            port: card.port.clone(),
            net,
            index: moved.index,
            socket,
        };
        talk.raise(true)?;
        Ok(talk)
    }

    fn connect(&self) {
        let _ = self.socket.connect(SocketAddr::from((PEER, 80)), true);
    }

    /// Has the card up or down, and knows the peer's address if it is up.
    fn raise(&self, is_up: bool) -> TestResult {
        let wanted = if is_up { flags::UP } else { 0 };
        self.net
            .change(|draft| draft.set_flags(self.index, wanted))
            .map_err(|_| "the card does not go up or down")?;
        let request = arp::Message {
            operation: arp::Operation::Request,
            sender_mac: PEER_MAC,
            sender_ip: PEER,
            target_mac: Mac::default(),
            target_ip: ADDRESS,
        };
        receive_on(&self.port, &arp_frame(&request));
        Ok(())
    }

    fn send(&self, length: usize) -> TestResult {
        let flags = SendFlags {
            dont_wait: true,
            ..SendFlags::default()
        };
        let written = self.socket.send(Data::Slice(&vec![0; length]), flags, true);
        check(written == Ok(length), "the connection took no data")
    }
}

impl Talk<Peer> {
    /// Waits until `length` bytes left, and checks that they did in order.
    fn finish(&self, length: usize) -> TestResult {
        let end = time::now() + Duration::from_secs(20);
        while self.peer.data().1 < length && time::now() < end {
            sched::sleep(Duration::from_millis(1));
        }
        let (_, sent, in_order) = self.peer.data();
        check(in_order, "a segment left before one built earlier")?;
        check(sent == length, "segments stay with nobody to deliver them")
    }
}

impl<D> Drop for Talk<D> {
    fn drop(&mut self) {
        self.socket.release();
    }
}

/// What an acknowledgment lets a connection send leaves after what the
/// connection is still sending.
fn segments_leave_in_order() -> TestResult {
    let is_first = AtomicBool::new(true);
    let talk = Talk::new(Box::new(move |peer, sent| {
        if is_first.swap(false, Ordering::Relaxed) {
            peer.acknowledge(sent);
        }
    }))?;
    talk.send(2 * WINDOW * MSS)?;
    let (sent, _, in_order) = talk.peer.data();
    check(sent.len() > WINDOW, "the acknowledgment let nothing go")?;
    check(in_order, "a segment left before one built earlier")
}

/// A thread that sends something each time it wakes up does not wait for one
/// that computes on its CPU, though it wakes nobody.
fn sender_goes_first() -> TestResult {
    let talk = Talk::new(Box::new(Peer::acknowledge))?;
    wake_beside_a_busy_thread(MANY_ROUNDS, move || talk.send(100).map(|()| true))?.go_first()
}

/// One CPU writes while another brings acknowledgments.
fn order_on_two_cpus() -> TestResult {
    const LENGTH: usize = 4 << 20;
    const PIECE: usize = 64 << 10;
    let talk = Arc::new(Talk::new(Box::new(|_, _| {}))?);
    let join = Join::new();
    let (writer, ends) = (talk.clone(), time::now() + Duration::from_secs(20));
    join.spawn(move || {
        let (piece, mut left) = (vec![0; PIECE], LENGTH);
        while left > 0 && time::now() < ends {
            let flags = SendFlags {
                dont_wait: true,
                ..SendFlags::default()
            };
            let data = Data::Slice(&piece[..left.min(PIECE)]);
            match writer.socket.send(data, flags, true) {
                Ok(taken) => left -= taken,
                Err(_) => sched::sleep(Duration::from_micros(50)),
            }
        }
        check(left == 0, "the writer did not get through")
    })?;
    let reader = talk.clone();
    join.spawn(move || {
        let (mut seen, mut read) = (0, 0);
        while read < LENGTH && time::now() < ends {
            let new = reader.peer.sent.lock()[seen..].to_vec();
            seen += new.len();
            // Each on its own, so that they come while the other CPU sends.
            for sent in new.iter().filter(|sent| sent.length > 0) {
                read += sent.length;
                irq::with_room(|| reader.peer.acknowledge(sent));
            }
            if new.is_empty() {
                sched::sleep(Duration::from_micros(20));
            }
        }
        Ok(())
    })?;
    join.wait(2)?;
    talk.finish(LENGTH)
}

/// How far a turn may go past its bound: as long as one packet may be.
const PACKET: usize = 64 << 10;

/// A system call ends though each segment that it sends brings an
/// acknowledgment, which lets two more go. The rest leaves in order.
fn turn_of_a_task_is_bounded() -> TestResult {
    const LENGTH: usize = 900 * MSS;
    let talk = Talk::new(Box::new(|peer, sent| peer.acknowledge(sent)))?;
    talk.send(LENGTH)?;
    let sent = talk.peer.data().1;
    check(sent > WINDOW * MSS, "the acknowledgments let nothing go")?;
    let most = WINDOW * MSS + (256 << 10) + PACKET;
    check(sent <= most, "a system call sends for others without end")?;
    talk.finish(LENGTH)
}

/// The same for an acknowledgment that finds nobody sending.
fn turn_of_an_interrupt_is_bounded() -> TestResult {
    const LENGTH: usize = 900 * MSS;
    static ANSWERS: AtomicBool = AtomicBool::new(false);
    ANSWERS.store(false, Ordering::Relaxed);
    let talk = Talk::new(Box::new(|peer, sent| {
        if ANSWERS.load(Ordering::Relaxed) {
            peer.acknowledge(sent);
        }
    }))?;
    talk.send(LENGTH)?;
    let (window, before, _) = talk.peer.data();
    let last = window.last().ok_or("nothing left")?;
    check(before == WINDOW * MSS, "the initial window is another")?;
    ANSWERS.store(true, Ordering::Relaxed);
    irq::with_room(|| talk.peer.acknowledge(last));
    let sent = talk.peer.data().1 - before;
    // It acknowledges a window, so twice that may go. Each segment of it that
    // is acknowledged leaves a packet of two, of which it delivers sixteen.
    let most = 2 * WINDOW * MSS + 16 * 2 * MSS;
    check(
        sent > 2 * WINDOW * MSS,
        "the acknowledgments let nothing go",
    )?;
    check(sent <= most, "an interrupt sends for others without end")?;
    talk.finish(LENGTH)
}

/// The turn ends with packets that go nowhere. Once there is a way, a timeout
/// sends them again.
fn turn_ends_without_a_route() -> TestResult {
    const LENGTH: usize = 2 * WINDOW * MSS;
    let talk = Talk::new(Box::new(|peer, sent| peer.acknowledge(sent)))?;
    talk.raise(false)?;
    talk.send(LENGTH)?;
    check(talk.peer.data().1 == 0, "a card that is down took data")?;
    talk.raise(true)?;
    talk.finish(LENGTH)
}

/// A queue that is dropped takes its packets along, but not the turn.
fn turn_of_a_dropped_queue_ends() -> TestResult {
    const LENGTH: usize = 2 * WINDOW * MSS;
    static ANSWERS: AtomicBool = AtomicBool::new(false);
    ANSWERS.store(false, Ordering::Relaxed);
    let talk = Talk::new(Box::new(|peer, sent| {
        if ANSWERS.load(Ordering::Relaxed) {
            peer.acknowledge(sent);
        }
    }))?;
    talk.send(LENGTH)?;
    let first = talk.peer.data().0.swap_remove(0).header;
    ANSWERS.store(true, Ordering::Relaxed);
    let local = SocketAddr::from((ADDRESS, first.src_port));
    let key = (local, SocketAddr::from((PEER, first.dst_port)));
    // It goes again in smaller segments.
    let mut out = inet::Queue::new(&talk.net);
    check(
        inet::tcp::too_big(key, first.seq, MSS - 100, &mut out),
        "the connection did not send its first segment",
    )?;
    drop(out);
    talk.finish(LENGTH)
}

/// Of acknowledgments that wait, the newest stands for those that say less.
/// Those that say the same once more all leave, as the peer counts them.
fn acknowledgments_that_wait() -> TestResult {
    const SEGMENTS: usize = 400;
    const LENGTH: usize = 100;
    const AGAIN: usize = 100;
    /// After how many segments the first one comes again. Linux's
    /// `TCP_MAX_QUICKACKS` is one more: the next ones are acknowledged at once.
    const QUICK: usize = 15;
    /// From how many on that wait one takes the place of another.
    const MANY: usize = 64;
    let is_first = AtomicBool::new(true);
    let talk = Talk::new(Box::new(move |peer, sent| {
        if !is_first.swap(false, Ordering::Relaxed) {
            return;
        }
        let (header, ack) = (&sent.header, sent.header.seq);
        for index in 0..SEGMENTS {
            let seq = 1 + (index * LENGTH) as u32;
            peer.say(header, Flags::ACK, ack, seq, LENGTH);
            if index % QUICK == 0 {
                peer.say(header, Flags::ACK, ack, 1, LENGTH);
            }
        }
        for _ in 0..AGAIN {
            peer.say(header, Flags::ACK, ack, 1, LENGTH);
        }
    }))?;
    talk.send(2 * MSS)?;
    let last = 1 + (SEGMENTS * LENGTH) as u32;
    let bare = || -> (Vec<Sent>, Vec<Sent>) {
        let sent = talk.peer.sent.lock().clone();
        let bare = sent.into_iter().filter(|sent| sent.length == 0);
        bare.partition(|sent| sent.header.ack == last)
    };
    // The backlog's thread may go on with the turn.
    let end = time::now() + Duration::from_secs(5);
    while bare().0.len() < AGAIN && time::now() < end {
        sched::sleep(Duration::from_millis(1));
    }
    let (all, more) = bare();
    check(more.len() + 1 >= MANY, "no acknowledgment waited")?;
    // Those that say the same twice stay.
    let most = MANY + SEGMENTS.div_ceil(QUICK);
    check(more.len() <= most, "the acknowledgments pile up")?;
    check(all.len() >= AGAIN, "duplicates were taken for one")
}

/// A connection that is reset while its data leaves ends after that.
fn reset_leaves_last() -> TestResult {
    static TALK: IrqSpinLock<Option<Arc<TcpSocket>>> = IrqSpinLock::new(None);
    let talk = Talk::new(Box::new(|_, _| {
        let socket = TALK.lock().take();
        if let Some(socket) = socket {
            socket.release();
        }
    }))?;
    talk.socket
        .set_options(|options| options.common.linger = Some(0));
    *TALK.lock() = Some(talk.socket.clone());
    talk.send(WINDOW * MSS)?;
    let (_, sent, in_order) = talk.peer.data();
    check(in_order && sent == WINDOW * MSS, "the reset overtook data")?;
    let last = talk.peer.sent.lock().last().map(|sent| sent.header.flags);
    check(
        last.is_some_and(|flags| flags.has(Flags::RST)),
        "the reset did not leave last",
    )
}

/// A transmit queue of [`Lanes`], which sends at once.
struct Lane {
    /// The segments with data, or a SYN, that came here.
    sent: Vec<Sent>,
    bytes: usize,
    waiting: u16,
    kicks: usize,
}

impl transmit::Ring for Lane {
    type Slot = Outgoing;

    fn prepare(frame: Frame) -> Option<Box<Outgoing>> {
        Some(Box::new(Outgoing { frame, local: None }))
    }

    fn frame(slot: &Outgoing) -> &Frame {
        &slot.frame
    }

    fn frame_mut(slot: &mut Outgoing) -> &mut Frame {
        &mut slot.frame
    }

    fn queue(slot: Box<Outgoing>) -> Pending {
        Pending::Software(slot)
    }

    fn take(pending: Pending) -> Box<Outgoing> {
        match pending {
            Pending::Software(slot) => slot,
            _ => unreachable!("the slot of another card"),
        }
    }

    fn room(&self) -> bool {
        true
    }

    fn empty(&self) -> bool {
        self.bytes == 0
    }

    fn add(&mut self, slot: Box<Outgoing>) -> Result<(), Box<Outgoing>> {
        self.bytes += slot.frame.len();
        self.waiting += 1;
        let sent = segment_in(&slot.frame);
        self.sent.extend(sent.filter(|sent| {
            // An acknowledgment may go by any queue.
            sent.length > 0 || sent.header.flags.has(Flags::SYN)
        }));
        Ok(())
    }

    fn waiting(&self) -> u16 {
        self.waiting
    }

    fn kick(&mut self) {
        self.waiting = 0;
        self.kicks += 1;
    }

    fn reclaim(&mut self) -> usize {
        core::mem::take(&mut self.bytes)
    }

    fn interrupts(&mut self, _enable: bool) -> bool {
        false
    }
}

/// A card with two transmit queues.
struct Lanes {
    lanes: [IrqSpinLock<transmit::Transmit<Lane>>; 2],
    bell: Once<Bell>,
    /// The device of the machine that it is, for a card with disciplines.
    on: Option<Arc<device::Device>>,
}

impl transmit::Card for Lanes {
    type Ring = Lane;

    fn tx(&self, index: usize) -> Option<&IrqSpinLock<transmit::Transmit<Lane>>> {
        self.lanes.get(index)
    }

    fn port(&self) -> Option<Arc<Port>> {
        None
    }

    fn bell(&self) -> Option<Bell> {
        self.bell.get().copied()
    }
}

impl Device for Lanes {
    fn transmit(&self, frame: Frame) {
        // A card that goes up also asks about its new IPv6 address and tells
        // of it, up to seconds later and from any CPU.
        if segment_in(&frame).is_some() {
            transmit::send(self, frame);
        }
    }

    fn ring(&self, queue: usize) {
        transmit::ring(self, queue);
    }

    fn queue_pairs(&self) -> usize {
        2
    }

    fn offloads(&self) -> Offloads {
        Offloads::default()
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}

    fn hardware(&self) -> Option<&Arc<device::Device>> {
        self.on.as_ref()
    }

    fn discipline(&self, index: usize, visit: &mut dyn FnMut(&mut qdisc::Discipline)) {
        if let Some(lane) = self.lanes.get(index) {
            visit(&mut lane.lock().discipline);
        }
    }
}

impl Lanes {
    fn new() -> Arc<Lanes> {
        Self::on(None)
    }

    fn on(on: Option<Arc<device::Device>>) -> Arc<Lanes> {
        let lane = || Lane {
            sent: Vec::new(),
            bytes: 0,
            waiting: 0,
            kicks: 0,
        };
        let lanes = Arc::new(Lanes {
            lanes: [(); 2].map(|()| IrqSpinLock::new(transmit::Transmit::new(lane()))),
            bell: Once::new(),
            on,
        });
        if let Some(bell) = Bell::of(lanes.clone()) {
            lanes.bell.call_once(|| bell);
        }
        lanes
    }

    /// How many segments went to queue `index`, how many times the card was
    /// told of some, and the last one.
    fn seen(&self, index: usize) -> (usize, usize, Option<Sent>) {
        let lane = &self.lanes[index].lock().ring;
        (lane.sent.len(), lane.kicks, lane.sent.last().cloned())
    }
}

/// Runs `body` on CPU `cpu` until it is done.
fn on_cpu(cpu: usize, body: impl FnOnce() -> TestResult + Send + 'static) -> TestResult {
    let join = Join::new();
    join.spawn_on(CpuSet(1 << cpu), body)?;
    join.wait(1)
}

/// A connection stays with one queue of its card while something is under way,
/// whichever CPU sends, and goes to that of the CPU that sends after that. A
/// doorbell that a CPU holds is that of the queue it sent to.
fn connection_keeps_its_queue() -> TestResult {
    const COUNT: usize = 40;
    if percpu::online().len() < 2 {
        return Ok(());
    }
    let talk = Arc::new(Talk::over(Lanes::new())?);
    let at = talk.clone();
    on_cpu(0, move || {
        at.connect();
        let syn = at.peer.seen(0).2;
        let syn = syn.ok_or("the connection was not asked for on the CPU's queue")?;
        let ack = syn.header.seq.wrapping_add(1);
        say(&at.port, &syn.header, Flags::SYN | Flags::ACK, ack, 0, 0);
        at.send(COUNT * MSS)
    })?;
    let at = talk.clone();
    on_cpu(1, move || {
        let (mut sent, mut told, mut last) = at.peer.seen(0);
        while sent <= COUNT {
            let all = last.ok_or("nothing was sent")?;
            let held = doorbell::hold();
            say(&at.port, &all.header, Flags::ACK, all.end(), 1, 0);
            let (more, still, newest) = at.peer.seen(0);
            check(more > sent, "the acknowledgment let nothing go here")?;
            check(
                still == told,
                "the card was told while its doorbell was held",
            )?;
            drop(held);
            (sent, told, last) = (more, at.peer.seen(0).1, newest);
            check(told == still + 1, "the card was not told of its queue")?;
        }
        check(at.peer.seen(1).0 == 0, "a segment went to another queue")?;
        let all = last.ok_or("nothing was sent")?;
        say(&at.port, &all.header, Flags::ACK, all.end(), 1, 0);
        at.send(MSS)?;
        let sent = at.peer.seen(1).0;
        check(sent == 1, "the queue is still that of another CPU")
    })
}

/// `default_qdisc` says what the queues of a card are as it first comes up,
/// and not later. Those that somebody chose before that stay.
fn card_comes_up_with_queues() -> TestResult {
    let on = device::add(
        None,
        "simulated-card",
        device::What::Platform { modalias: "" },
    );
    let card = netdev::add_ethernet(Lanes::on(Some(on.clone())), MAC, ETHERNET_MTU, ETHERNET_MTU);
    let before = *qdisc::DEFAULT.lock();
    let result = queues_of_a_card(&card);
    *qdisc::DEFAULT.lock() = before;
    links::unplug(&card.port);
    device::remove(&on);
    result
}

fn queues_of_a_card(card: &Interface) -> TestResult {
    let net = &Net::INITIAL;
    let is_next = |kind| *qdisc::DEFAULT.lock() = kind;
    let raise = |is_up: bool| {
        let wanted = if is_up { flags::UP } else { 0 };
        let changed = net.change(|draft| draft.set_flags(card.index, wanted));
        changed.map_err(|_: Errno| "the card does not go up or down")
    };
    let has = |root: &str, leaf: &str, why| {
        let config = net.config();
        let link = config.link(card.index).ok_or("the card is gone")?;
        let mut is_right = card.qdisc_name(link.is_up()) == root;
        for index in 0..card.tx_queues() {
            card.discipline(index, |it| is_right &= it.queue.kind.name() == leaf);
        }
        check(is_right, why)
    };
    let is_left = || {
        let left = qdisc::record::recorded(net, INITIAL);
        let left = left.map_err(|_| "no memory for a record")?;
        let mut queues = left.queues.iter();
        Ok::<_, &str>(queues.any(|queue| queue.interface == card.index))
    };
    let name = card.qdisc_name(false);
    check(name == "noop", "a card has queues before it comes up")?;
    let is_gone = netlink::set_root(net, card.index, None);
    check(!is_gone, "queues that are not there go")?;

    is_next(QueueKind::Fq(Default::default()));
    raise(true)?;
    has("mq", "fq", "a card comes up without the default queues")?;
    check(!is_left()?, "queues are left that the next kernel makes")?;
    is_next(QueueKind::Pfifo);
    check(is_left()?, "a card would get other queues")?;
    raise(false)?;
    check(is_left()?, "a card that is down would get other queues")?;
    raise(true)?;
    has("mq", "fq", "a card that comes up again has other queues")?;

    let is_gone = netlink::set_root(net, card.index, None);
    check(is_gone, "the queues of a card do not go")?;
    has("mq", "pfifo", "a card that is up has no new queues")?;
    raise(false)?;
    let is_gone = netlink::set_root(net, card.index, None);
    check(is_gone, "the queues of a card that is down do not go")?;
    has("noop", "pfifo", "a card that is down has new queues")?;
    is_next(QueueKind::Bfifo);
    check(!is_left()?, "a card without queues leaves some")?;
    is_next(QueueKind::Pfifo);

    let is_there = netlink::set_root(net, card.index, Some("mq"));
    check(is_there, "a card that is down takes no queues")?;
    is_next(QueueKind::Bfifo);
    raise(true)?;
    has(
        "mq",
        "pfifo",
        "a card comes up without the queues it was given",
    )
}
