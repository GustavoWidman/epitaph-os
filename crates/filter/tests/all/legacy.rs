//! The tables of `iptables-legacy`.
//!
//! `data/legacy/*.replace` are what the options of `iptables-legacy-restore`
//! 1.8.13 have in them for the `*.rules` beside: `struct ipt_replace` and the
//! entries, on a machine with 64 bits, with zero for the address of the
//! counters.

use crate::common;

use std::net::IpAddr;

use abi::Errno;
use common::{
    datagram, ends, expression, hook, packet, tcp, udp, Batch, Link, World, ACCEPT, DROP, INSIDE,
    OUTSIDE, SYN,
};
use filter::{
    context::{family, Hook, Meta, Reject},
    hooks::Outcome,
    legacy::{self, Request, Table, Which, HEADER},
    wire::Put,
};

const FILTER: &[u8] = include_bytes!("data/legacy/filter.v4.replace");
const FILTER6: &[u8] = include_bytes!("data/legacy/filter.v6.replace");
const NAT: &[u8] = include_bytes!("data/legacy/nat.v4.replace");
const MANGLE: &[u8] = include_bytes!("data/legacy/mangle.v4.replace");

static LOOPBACK: Link = Link(1, "lo");

/// Fields of `struct ipt_replace`.
mod field {
    pub const HOOKS: usize = 32;
    pub const COUNT: usize = 36;
    pub const SIZE: usize = 40;
    /// Those of the hook for input.
    pub const START: usize = 48;
    pub const POLICY: usize = 68;
    pub const OLD_COUNT: usize = 84;
}

/// Fields of `struct ipt_entry` and of a target in it.
mod entry {
    pub const LENGTH: usize = 112;
    pub const FLAGS: usize = 82;
    pub const INVERTED: usize = 83;
    /// Of `struct ip6t_entry`.
    pub const INVERTED_V6: usize = 132;
    pub const TARGET: usize = 88;
    pub const NEXT: usize = 90;
    pub const FROM: usize = 92;
    pub const COUNTERS: usize = 96;
    /// Of an entry without matches.
    pub const VERDICT: usize = LENGTH + 32;
}

fn u16_at(bytes: &[u8], at: usize) -> usize {
    u16::from_ne_bytes([bytes[at], bytes[at + 1]]).into()
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_ne_bytes());
}

/// Where each entry of a blob is.
fn places(blob: &[u8], next: usize) -> Vec<usize> {
    let mut places = vec![0];
    while let Some(&last) = places.last() {
        let end = last + u16_at(blob, last + next);
        if end == blob.len() {
            break;
        }
        places.push(end);
    }
    places
}

/// Sets a table to what an option of a program has in it.
fn replace(world: &mut World, v6: bool, option: &[u8]) -> Result<(), Errno> {
    let refused = |refused: filter::wire::Refused| refused.errno;
    let (header, entries) = option.split_at(HEADER);
    let header: &[u8; HEADER] = header.try_into().expect("the header");
    let request = Request::parse(header).map_err(refused)?;
    open(world, v6, request.which);
    let (host, limits) = (&world.machine, world.limits);
    let old = &world.ruleset;
    let new = legacy::replace(old, v6, &request, entries.to_vec(), host, limits);
    world.ruleset = new.map_err(refused)?;
    Ok(())
}

fn open(world: &mut World, v6: bool, which: Which) {
    let new = legacy::open(&world.ruleset, v6, which, &world.machine, world.limits);
    if let Some(new) = new.expect("a new table") {
        world.ruleset = new;
    }
}

fn with(v6: bool, option: &[u8]) -> World {
    let mut world = World::new();
    replace(&mut world, v6, option).expect("a good table");
    world
}

fn table(world: &World, v6: bool, which: Which) -> &Table {
    world.ruleset.legacy.get(v6, which).expect("a table")
}

/// The packets that each entry of a table of IPv4 counted.
fn counted(world: &World, which: Which) -> Vec<u64> {
    let blob = table(world, false, which).blob().expect("the entries");
    let places = places(&blob, entry::NEXT).into_iter();
    let packets = places.map(|at| {
        let bytes = &blob[at + entry::COUNTERS..][..8];
        u64::from_ne_bytes(bytes.try_into().expect("a counter"))
    });
    packets.collect()
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

const ROUTER: &str = "10.0.0.1";

fn to_tcp(src: &str, dst: &str, port: u16) -> Vec<u8> {
    tcp((ip(src), 1000), (ip(dst), port), SYN, 0, 0)
}

fn to_udp(src: &str, dst: &str, port: u16) -> Vec<u8> {
    udp((ip(src), 1000), (ip(dst), port), b"hello")
}

fn input(world: &World, bytes: Vec<u8>, from: &Link) -> Outcome {
    let mut meta = Meta::default();
    world.hook(
        Hook::Input,
        &mut datagram(bytes),
        &mut meta,
        Some(from),
        None,
    )
}

fn forward(world: &World, bytes: Vec<u8>, mark: u32) -> Outcome {
    let mut meta = Meta {
        mark,
        ..Meta::default()
    };
    let packet = &mut datagram(bytes);
    let links = (Some(&INSIDE), Some(&OUTSIDE));
    world.hook(Hook::Forward, packet, &mut meta, links.0, links.1)
}

#[test]
fn what_a_program_sets_comes_back() {
    for (v6, option) in [
        (false, FILTER),
        (true, FILTER6),
        (false, NAT),
        (false, MANGLE),
    ] {
        let world = with(v6, option);
        let (header, sent) = option.split_at(HEADER);
        let request = Request::parse(header.try_into().expect("the header")).expect("good");
        let table = table(&world, v6, request.which);
        let info = table.info();
        // The name and the hooks, then where those have their chains, the
        // number of entries and their size.
        assert_eq!(info[..36], header[..36]);
        let of_hooks = |bytes: &[u8], from: usize| -> Vec<u32> {
            let hooks = (0..5).filter(|hook| request.which.hooks() & 1 << hook != 0);
            hooks.map(|hook| u32_at(bytes, from + hook * 4)).collect()
        };
        assert_eq!(of_hooks(&info, 36), of_hooks(header, 44));
        assert_eq!(of_hooks(&info, 56), of_hooks(header, 64));
        assert_eq!(info[76..84], header[36..44]);
        let mut blob = table.blob().expect("the entries");
        let (next, from) = match v6 {
            true => (142, 144),
            false => (entry::NEXT, entry::FROM),
        };
        for place in places(sent, next) {
            // The kernel says from which hooks packets come.
            put(&mut blob, place + from, 0);
        }
        assert!(blob == sent, "{} is another one", request.which.name());
    }
}

#[test]
fn an_entry_says_from_which_hooks_packets_come() {
    let world = with(false, FILTER);
    let blob = table(&world, false, Which::Filter)
        .blob()
        .expect("the entries");
    let places = places(&blob, entry::NEXT).into_iter();
    let from: Vec<u32> = places.map(|at| u32_at(&blob, at + entry::FROM)).collect();
    let (input, forward, output) = (2, 4, 8);
    let mut wanted = [[input; 7].as_slice(), &[forward; 4], &[output; 3]].concat();
    // No packet comes to the start of a chain, which has its name, to the end of
    // KNOWN behind a rule that accepts everything, or to that of the table.
    wanted.extend([0, input, input, input, 0]);
    wanted.extend([0, input, input]);
    wanted.extend([0, input, input, input]);
    wanted.push(0);
    assert_eq!(from, wanted);
}

/// The numbers of the entries that count a packet to this machine.
fn way(world: &World, bytes: Vec<u8>, from: &Link) -> (Outcome, Vec<usize>) {
    let before = counted(world, Which::Filter);
    let outcome = input(world, bytes, from);
    let after = counted(world, Which::Filter);
    let pairs = before.iter().zip(&after).enumerate();
    let counted = pairs.filter(|(_, (before, after))| before != after);
    (outcome, counted.map(|(number, _)| number).collect())
}

#[test]
fn packets_go_through_the_entries_that_they_should() {
    // As the program lays them out: the rules of INPUT from 0 on, and its
    // policy. KNOWN has rules from 15 on, LAST the one at 20 and SERVICES from
    // 23 on, each with the end of the chain behind them.
    const POLICY: usize = 6;
    const END_OF_LAST: usize = 21;
    const END_OF_SERVICES: usize = 25;
    let world = with(false, FILTER);
    let way = |bytes, from| way(&world, bytes, from);
    let (accept, drop) = (Outcome::Accept, Outcome::Drop);

    let local = to_tcp("127.0.0.1", "127.0.0.1", 22);
    assert_eq!(way(local, &LOOPBACK), (accept, vec![0]));
    let ssh = to_tcp("10.0.0.5", ROUTER, 22);
    let there_and_back = vec![1, POLICY, 16, 23, 24, END_OF_SERVICES];
    assert_eq!(way(ssh.clone(), &INSIDE), (drop, there_and_back));
    assert_eq!(world.machine.lines.borrow().len(), 1);
    assert_eq!(
        way(ssh, &OUTSIDE),
        (drop, vec![POLICY]),
        "another interface"
    );
    let web = to_tcp("10.0.0.5", ROUTER, 80);
    assert_eq!(way(web, &INSIDE), (accept, vec![1, 17, 23]));
    let refused = to_tcp("10.0.0.7", ROUTER, 80);
    assert_eq!(way(refused, &INSIDE), (drop, vec![1, 15, 23]));
    let inverted = to_tcp("10.0.0.5", "10.0.0.9", 80);
    assert_eq!(way(inverted, &INSIDE), (drop, vec![POLICY]));

    // Behind a goto the end of the chain is that of INPUT: the rule at 5 would
    // accept both.
    let name = to_udp("10.0.0.5", ROUTER, 53);
    let gone = vec![2, POLICY, END_OF_LAST];
    assert_eq!(way(name, &INSIDE), (drop, gone));
    let name = to_udp("10.0.0.53", ROUTER, 53);
    assert_eq!(way(name, &INSIDE), (accept, vec![2, 20]));
    // A return in INPUT goes to the policy, which counts it.
    let returned = to_udp("10.0.0.66", ROUTER, 54);
    assert_eq!(way(returned, &INSIDE), (drop, vec![3, POLICY]));
    let other = to_udp("10.0.0.5", ROUTER, 54);
    assert_eq!(way(other, &INSIDE), (accept, vec![5]));

    let ping = || packet(ip("10.0.0.5"), ip(ROUTER), 1, &[8, 0, 0, 0, 0, 0, 0, 0], 2);
    assert_eq!(way(ping(), &INSIDE), (accept, vec![4]));
    assert_eq!(way(ping(), &INSIDE), (accept, vec![4]));
    assert_eq!(way(ping(), &INSIDE), (drop, vec![POLICY]), "over the limit");
}

#[test]
fn counters_have_packets_and_bytes() {
    let world = with(false, FILTER);
    let bytes = to_udp("10.0.0.66", ROUTER, 54);
    let length = bytes.len() as u64;
    for _ in 0..3 {
        input(&world, bytes.clone(), &INSIDE);
    }
    let blob = table(&world, false, Which::Filter)
        .blob()
        .expect("the entries");
    let policy = u32_at(FILTER, field::POLICY) as usize;
    let counters = &blob[policy + entry::COUNTERS..][..16];
    assert_eq!(counters[..8], 3_u64.to_ne_bytes());
    assert_eq!(counters[8..], (3 * length).to_ne_bytes());
}

#[test]
fn a_forwarded_packet_meets_matches_and_targets() {
    let world = with(false, FILTER);
    let out = |port| to_tcp("10.0.0.5", "198.51.100.9", port);
    assert_eq!(forward(&world, out(80), 0), Outcome::Accept);
    assert_eq!(forward(&world, out(80), 0x101), Outcome::Drop);
    let refused = Outcome::Reject(Reject::Icmp { kind: 3, code: 10 });
    let other = to_udp("10.0.0.5", "198.51.100.9", 80);
    assert_eq!(forward(&world, other, 0), refused);
    // The second fragment of a segment.
    let mut fragment = out(80);
    fragment[6..8].copy_from_slice(&3_u16.to_be_bytes());
    fragment[10..12].fill(0);
    let sum = !common::sum(&fragment[..20]);
    fragment[10..12].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(forward(&world, fragment, 0), Outcome::Drop);
    let packets = counted(&world, Which::Filter);
    assert_eq!(packets[7..11], [1, 1, 1, 1]);
}

#[test]
fn a_table_of_ipv6_sees_packets_of_ipv6() {
    let world = with(true, FILTER6);
    let (inside, router) = ("fd00::5", "2001:db8:2::1");
    let web = |src, port| to_tcp(src, router, port);
    assert_eq!(input(&world, web(inside, 22), &INSIDE), Outcome::Accept);
    assert_eq!(input(&world, web(inside, 23), &INSIDE), Outcome::Drop);
    let refused = Outcome::Reject(Reject::Icmp { kind: 1, code: 4 });
    assert_eq!(input(&world, web("2001:db8::9", 22), &OUTSIDE), refused);
    let ping = packet(ip(inside), ip(router), 58, &[128, 0, 0, 0, 0, 0, 0, 0], 2);
    assert_eq!(input(&world, ping, &INSIDE), Outcome::Accept);
    let old = to_tcp("10.0.0.5", ROUTER, 23);
    assert_eq!(input(&world, old, &INSIDE), Outcome::Accept, "of IPv4");
}

/// Without the flag that asks for fragments, the inverted one is for no packet of
/// IPv4 and says nothing of IPv6.
#[test]
fn an_inverted_fragment_flag_stands_alone() {
    const NOT_FRAGMENT: u8 = 0x20;
    let mut option = FILTER.to_vec();
    option[HEADER + entry::INVERTED] |= NOT_FRAGMENT;
    let world = with(false, &option);
    let local = to_tcp("127.0.0.1", "127.0.0.1", 22);
    let (_, counted) = way(&world, local, &LOOPBACK);
    assert!(!counted.contains(&0), "the first entry is for it");

    let mut option = FILTER6.to_vec();
    option[HEADER + entry::INVERTED_V6] |= NOT_FRAGMENT;
    let world = with(true, &option);
    let ssh = to_tcp("fd00::5", "2001:db8:2::1", 22);
    assert_eq!(input(&world, ssh, &INSIDE), Outcome::Accept);
}

#[test]
fn a_mark_finds_another_route() {
    let world = with(false, MANGLE);
    let output = |port| {
        let mut meta = Meta::default();
        let mut packet = datagram(to_udp(ROUTER, "198.51.100.9", port));
        let outcome = world.hook(Hook::Output, &mut packet, &mut meta, None, Some(&OUTSIDE));
        (outcome, meta.mark)
    };
    assert_eq!(output(53), (Outcome::Reroute, 7));
    assert_eq!(output(54), (Outcome::Accept, 0));
}

/// A table of `nft` that sends what comes for port 80 to another port.
fn redirecting() -> Vec<u8> {
    let mut batch = Batch::new(family::IPV4);
    let redirect = expression("redir", |out| out.be32(1, 1));
    batch
        .table()
        .base("pre", "nat", (hook::PREROUTING, -100), ACCEPT)
        .rule("pre", &[common::load(1, &9_u16.to_be_bytes()), redirect]);
    batch.end()
}

/// Where a connection to port 80 of the router leads.
fn arrives(world: &World) -> (IpAddr, u16) {
    let mut packet = datagram(to_tcp("198.51.100.9", "192.0.2.1", 80));
    let mut meta = Meta::default();
    let outcome = world.hook(
        Hook::Prerouting,
        &mut packet,
        &mut meta,
        Some(&OUTSIDE),
        None,
    );
    assert_eq!(outcome, Outcome::Accept);
    ends(&packet).1
}

/// Each table is asked where Linux has it, among chains of `nft` that let nothing
/// through.
#[test]
fn tables_have_their_places_in_the_hooks() {
    let (local, all) = ([1, 2, 3].as_slice(), [0, 1, 2, 3, 4].as_slice());
    for (which, hooks, priority) in [
        (Which::Raw, [0, 3].as_slice(), -300),
        (Which::Mangle, all, -150),
        (Which::Filter, local, 0),
        (Which::Security, local, 50),
    ] {
        for (&number, comes_first) in hooks.iter().flat_map(|hook| [(hook, true), (hook, false)]) {
            let beside = if comes_first {
                priority + 1
            } else {
                priority - 1
            };
            let mut batch = Batch::new(family::IPV4);
            batch
                .table()
                .base("nothing", "filter", (number, beside), DROP);
            let mut world = World::new();
            world.load(&batch.end());
            open(&mut world, false, which);
            let mut packet = datagram(to_tcp("10.0.0.5", ROUTER, 22));
            let hook = Hook::ALL[number as usize];
            let links = (Some(&INSIDE as _), Some(&OUTSIDE as _));
            let outcome = world.hook(hook, &mut packet, &mut Meta::default(), links.0, links.1);
            assert_eq!(outcome, Outcome::Drop);
            let packets: u64 = counted(&world, which).iter().sum();
            assert_eq!(packets, comes_first.into(), "{which:?} in {hook:?}");
        }
    }
}

#[test]
fn both_kinds_of_nat_go_in_one_order() {
    let web = (ip("10.0.0.2"), 8080);
    let world = with(false, NAT);
    assert_eq!(arrives(&world), web);
    // The newer one of two with the same priority is asked first, and what it
    // decides holds.
    let mut world = with(false, NAT);
    world.load(&redirecting());
    assert_eq!(arrives(&world), (ip("192.0.2.1"), 9));
    let mut world = World::new();
    world.load(&redirecting());
    replace(&mut world, false, NAT).expect("a good table");
    assert_eq!(arrives(&world), web);
    // One that is replaced stays where it is.
    let mut world = World::new();
    open(&mut world, false, Which::Nat);
    world.load(&redirecting());
    replace(&mut world, false, NAT).expect("a good table");
    assert_eq!(arrives(&world), (ip("192.0.2.1"), 9));
}

#[test]
fn addresses_are_translated_on_the_way_out() {
    let world = with(false, NAT);
    let mut packet = datagram(to_tcp("10.0.0.5", "198.51.100.9", 80));
    assert_eq!(
        world.forward(&mut packet, &INSIDE, &OUTSIDE),
        Outcome::Accept
    );
    assert_eq!(ends(&packet).0 .0, ip("192.0.2.1"));
}

#[test]
fn without_who_looks_for_connections_nat_sees_no_packet() {
    let mut world = World::new();
    open(&mut world, false, Which::Nat);
    arrives(&world);
    assert_eq!(counted(&world, Which::Nat), [0; 5]);
}

#[test]
fn nf_tables_know_nothing_of_it() {
    let mut world = World::new();
    world.load(&redirecting());
    let listed = |world: &World| {
        let mut writer = net::netlink::Writer::new(usize::MAX);
        let header = net::netlink::Header {
            kind: 10 << 8 | 1,
            flags: 0x301,
            ..Default::default()
        };
        let all = filter::wire::Generic::default();
        writer.message(header, &all, |_| {});
        world.ask(&writer.into_bytes()).expect("the tables")
    };
    let (tables, generation) = (listed(&world), world.ruleset.generation);
    replace(&mut world, false, FILTER).expect("a good table");
    assert!(listed(&world) == tables);
    assert_eq!(world.ruleset.generation, generation);
}

#[test]
fn a_new_table_accepts_everything() {
    for v6 in [false, true] {
        for which in Which::ALL {
            let mut world = World::new();
            open(&mut world, v6, which);
            let table = table(&world, v6, which);
            assert_eq!(table.count() as u32, which.hooks().count_ones() + 1);
            assert_eq!(world.ruleset.legacy.iter().count(), 1);
        }
    }
    let mut world = World::new();
    open(&mut world, false, Which::Filter);
    let bytes = to_tcp("10.0.0.5", ROUTER, 22);
    assert_eq!(input(&world, bytes, &INSIDE), Outcome::Accept);
    assert_eq!(counted(&world, Which::Filter), [1, 0, 0, 0]);
}

/// Why nobody takes the filter table once `change` was at it.
fn refusal(change: impl FnOnce(&mut [u8], &mut [u8])) -> Option<Errno> {
    let mut option = FILTER.to_vec();
    let (header, entries) = option.split_at_mut(HEADER);
    change(header, entries);
    let mut world = World::new();
    let error = replace(&mut world, false, &option).err();
    if error.is_some() {
        let count = world
            .ruleset
            .legacy
            .iter()
            .next()
            .map(|table| table.count());
        assert!(count.is_none_or(|count| count == 4), "the old one is gone");
    }
    error
}

#[test]
fn what_is_broken_is_refused() {
    let places = places(&FILTER[HEADER..], entry::NEXT);
    let at = |number: usize| places[number];
    let (policy, udp, multiport) = (at(6), at(5), at(23));
    let invalid = Some(Errno::EINVAL);
    let around = Some(Errno::ELOOP);
    assert_eq!(refusal(|_, _| {}), None);
    let of_header = |field: usize, value: u32| refusal(|header, _| put(header, field, value));
    let count = u32_at(FILTER, field::COUNT);
    let size = u32_at(FILTER, field::SIZE);

    assert_eq!(refusal(|header, _| header[0] = b'x'), Some(Errno::ENOENT));
    assert_eq!(of_header(field::HOOKS, 0xf), invalid, "a hook too many");
    assert_eq!(of_header(field::HOOKS, 6), invalid, "a hook too few");
    for wrong in [0, count - 1, count + 1, u32::MAX] {
        assert_eq!(of_header(field::COUNT, wrong), invalid, "{wrong} entries");
    }
    assert_eq!(of_header(field::SIZE, size - 8), invalid);
    assert_eq!(of_header(field::OLD_COUNT, 0), invalid);
    assert_eq!(of_header(field::OLD_COUNT, 5), Some(Errno::EAGAIN));
    for start in [4, 8, size, u32::MAX, at(7) as u32] {
        assert_eq!(
            of_header(field::START, start),
            invalid,
            "a chain at {start}"
        );
    }
    for start in [4, udp as u32, size, u32::MAX, at(10) as u32] {
        assert_eq!(
            of_header(field::POLICY, start),
            invalid,
            "a policy at {start}"
        );
    }

    let put16 = |place: usize, value: u16| {
        refusal(|_, entries| entries[place..place + 2].copy_from_slice(&value.to_ne_bytes()))
    };
    let length = u16_at(&FILTER[HEADER..], udp + entry::NEXT) as u16;
    for wrong in [0, 8, 111, 143, length - 8, length + 4, length + 8, u16::MAX] {
        assert_eq!(put16(udp + entry::NEXT, wrong), invalid, "{wrong} long");
    }
    for wrong in [0, 104, 113, 120, length - 8, length, u16::MAX] {
        assert_eq!(put16(udp + entry::TARGET, wrong), invalid, "target {wrong}");
    }
    let target = udp + entry::LENGTH;
    for wrong in [0, 31, 32, 41, 48, u16::MAX] {
        assert_eq!(put16(target, wrong), invalid, "a target {wrong} long");
    }
    let of_match = multiport + entry::LENGTH;
    for wrong in [0, 31, 32, 72, 79, 81, 88, u16::MAX] {
        assert_eq!(put16(of_match, wrong), invalid, "a match {wrong} long");
    }
    let set = |place: usize, value: u8| refusal(|_, entries| entries[place] = value);
    assert_eq!(set(udp + entry::FLAGS, 4), invalid);
    assert_eq!(set(udp + entry::INVERTED, 0x80), invalid);
    // Names: one without an end, one that nobody knows, and a revision.
    assert_eq!(
        refusal(|_, all| all[of_match + 2..of_match + 31].fill(b'x')),
        invalid
    );
    assert_eq!(set(of_match + 2, b'x'), Some(Errno::ENOENT));
    assert_eq!(set(of_match + 31, 9), Some(Errno::EPROTOTYPE));

    let verdict = |entry: usize, value: i32| {
        refusal(|_, entries| put(entries, entry + entry::VERDICT, value as u32))
    };
    for wrong in [0, -3, -6, -7, i32::MIN] {
        assert_eq!(verdict(udp, wrong), invalid, "the verdict {wrong}");
    }
    assert_eq!(verdict(udp, -4), None, "a queue");
    assert_eq!(verdict(policy, -5), invalid, "a policy that goes back");
    assert_eq!(
        verdict(policy, at(20) as i32),
        invalid,
        "a policy that jumps"
    );
    assert_eq!(set(policy, 1), invalid, "a policy with an address");
    for wrong in [1, at(20) as i32 + 8, size as i32, i32::MAX] {
        assert_eq!(verdict(udp, wrong), around, "a jump to {wrong}");
    }
    assert_eq!(verdict(udp, udp as i32), around, "to itself");
    assert_eq!(verdict(udp, 0x70), around, "into an entry");
    assert_eq!(verdict(udp, at(1) as i32), around, "back in its chain");
    assert_eq!(verdict(at(15), at(23) as i32), around, "back to who called");
    assert_eq!(verdict(at(15), at(20) as i32), None, "to another chain");
    // The end of a chain that lets packets run on into the next, and then over
    // the end of the table.
    let end = refusal(|_, entries| entries[at(25) + 80] = 6);
    assert_eq!(end, around);
}

#[test]
fn what_is_cut_off_is_refused() {
    for length in (0..FILTER.len() - HEADER).step_by(4) {
        let mut option = FILTER[..HEADER + length].to_vec();
        put(&mut option, field::SIZE, length as u32);
        let error = replace(&mut World::new(), false, &option).err();
        assert_eq!(error, Some(Errno::EINVAL), "{length} bytes");
    }
}

/// Whatever a table says, packets come out of it.
#[test]
fn random_changes_do_no_harm() {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as usize % below
    };
    let packets = [
        to_tcp("10.0.0.5", ROUTER, 22),
        to_tcp("10.0.0.7", ROUTER, 80),
        to_udp("10.0.0.53", ROUTER, 53),
        packet(ip("10.0.0.5"), ip(ROUTER), 1, &[8, 0, 0, 0, 0, 0, 0, 0], 2),
    ];
    let mut taken = 0;
    for _ in 0..20_000 {
        let option = [FILTER, NAT, MANGLE][random(3)];
        let mut option = option.to_vec();
        for _ in 0..1 + random(3) {
            let at = 32 + random(option.len() - 32);
            option[at] = match random(3) {
                0 => random(256) as u8,
                1 => option[at] ^ 1 << random(8),
                _ => [0, 8, 0xff, 0xfe][random(4)],
            };
        }
        let mut world = World::new();
        if replace(&mut world, false, &option).is_err() {
            continue;
        }
        taken += 1;
        for bytes in &packets {
            for hook in Hook::ALL.into_iter().take(5) {
                let mut meta = Meta::default();
                let mut packet = datagram(bytes.clone());
                let links = (Some(&INSIDE), Some(&OUTSIDE));
                world.hook(hook, &mut packet, &mut meta, links.0, links.1);
            }
        }
        let table = world.ruleset.legacy.iter().next().expect("a table");
        assert_eq!(table.blob().expect("the entries").len(), table.size());
    }
    assert!(taken > 1000, "only {taken} were taken");
}

/// A filter table with chains below each other, each with `calls` calls of the
/// next one.
fn nested(chains: usize, calls: usize) -> Vec<u8> {
    let (accept, back) = (-2_i32, -5_i32);
    let mut blob = Vec::new();
    let mut count = 0;
    let mut add = |blob: &mut Vec<u8>, verdict: i32| {
        let start = blob.len();
        blob.resize(start + entry::LENGTH + 40, 0);
        let one = &mut blob[start..];
        one[entry::TARGET..][..2].copy_from_slice(&(entry::LENGTH as u16).to_ne_bytes());
        one[entry::NEXT..][..2].copy_from_slice(&(entry::LENGTH as u16 + 40).to_ne_bytes());
        one[entry::LENGTH] = 40;
        put(one, entry::VERDICT, verdict as u32);
        count += 1;
        start as u32
    };
    // The chain of a hook has its calls and the policy, and every other one its
    // calls and the way back.
    let each = (calls + 1) * (entry::LENGTH + 40);
    let mut hooks = Vec::new();
    for chain in 0..chains {
        let start = blob.len() as u32;
        for _ in 0..calls {
            // The policies of the other hooks are behind the first chain, and
            // the last one calls nobody.
            let next = (chain + 1) * each + 2 * (entry::LENGTH + 40);
            let verdict = if chain + 1 == chains {
                back
            } else {
                next as i32
            };
            add(&mut blob, verdict);
        }
        let end = add(&mut blob, if chain == 0 { accept } else { back });
        if chain == 0 {
            hooks.push((start, end));
            for _ in 0..2 {
                let policy = add(&mut blob, accept);
                hooks.push((policy, policy));
            }
        }
    }
    let mut option = FILTER[..HEADER].to_vec();
    put(&mut option, field::COUNT, count);
    put(&mut option, field::SIZE, blob.len() as u32);
    for (hook, (start, policy)) in hooks.into_iter().enumerate() {
        put(&mut option, field::START + hook * 4, start);
        put(&mut option, field::POLICY + hook * 4, policy);
    }
    option.extend(blob);
    option
}

#[test]
fn chains_are_only_so_deep() {
    for (chains, works) in [
        (2, true),
        (17, true),
        (129, true),
        (130, false),
        (5000, false),
    ] {
        let mut world = World::new();
        let error = replace(&mut world, false, &nested(chains, 1)).err();
        assert_eq!(error, (!works).then_some(Errno::ELOOP), "{chains} chains");
        if works {
            let bytes = to_tcp("10.0.0.5", ROUTER, 22);
            assert_eq!(input(&world, bytes, &INSIDE), Outcome::Accept);
            assert_eq!(counted(&world, Which::Filter)[1], 1, "it comes back");
        }
    }
}

#[test]
fn a_way_through_the_chains_has_a_bound() {
    let taken = |option: &[u8], steps: u64| {
        let mut world = World::new();
        world.limits.steps = steps;
        match replace(&mut world, false, option) {
            Ok(()) => true,
            Err(error) => {
                assert_eq!(error, Errno::ELOOP);
                false
            }
        }
    };
    // An entry is a step, and one that calls takes those of the chain as well.
    // The last chain ends with its first entry.
    let steps = (1..10).fold(1, |next, _| 2 * (1 + next) + 1);
    let doubling = nested(10, 2);
    assert!(taken(&doubling, steps) && !taken(&doubling, steps - 1));
    let most = common::LIMITS.steps;
    assert!(!taken(&nested(40, 2), most) && taken(&nested(40, 2), u64::MAX));
    assert!(taken(FILTER, most / 10_000), "a usual one is far from it");
}

#[test]
fn memory_has_a_bound_and_comes_back() {
    let mut world = World::new();
    world.limits.memory = 1 << 20;
    let large = nested(2, 3000);
    assert_eq!(replace(&mut world, false, &large), Err(Errno::ENOMEM));
    // Only the table that is there counts, however often it changes.
    for _ in 0..200 {
        let small = {
            let mut option = nested(2, 200);
            let count = table_count(&world);
            put(&mut option, field::OLD_COUNT, count);
            option
        };
        replace(&mut world, false, &small).expect("room for one");
    }
    // Memory that runs out in the middle leaves the old table.
    for left in 0..3 {
        let mut option = nested(2, 200);
        put(&mut option, field::OLD_COUNT, table_count(&world));
        common::UNTIL_REFUSED.set(Some(left));
        let refused = replace(&mut world, false, &option);
        common::UNTIL_REFUSED.set(None);
        assert!(matches!(refused, Ok(()) | Err(Errno::ENOMEM)));
        if left == 0 {
            assert_eq!(refused, Err(Errno::ENOMEM));
        }
        assert_eq!(table_count(&world), 2 * 201 + 2);
    }
}

fn table_count(world: &World) -> u32 {
    let table = world.ruleset.legacy.get(false, Which::Filter);
    table.map_or(4, |table| table.count() as u32)
}

#[test]
fn a_program_reads_and_adds_counters() {
    let world = with(false, FILTER);
    let table = table(&world, false, Which::Filter);
    input(&world, to_udp("10.0.0.66", ROUTER, 54), &INSIDE);
    let counters: Vec<u8> = table.counters().flatten().collect();
    assert_eq!(counters.len(), table.count() * legacy::COUNTERS);
    let packets: Vec<u8> = counters
        .as_chunks::<16>()
        .0
        .iter()
        .map(|one| one[0])
        .collect();
    let packets: Vec<u64> = packets.into_iter().map(u64::from).collect();
    assert_eq!(packets, counted(&world, Which::Filter));
    table.add(&counters).expect("as many counters");
    let twice: Vec<u64> = packets.iter().map(|packets| 2 * packets).collect();
    assert_eq!(counted(&world, Which::Filter), twice);
    let few = table.add(&counters[16..]);
    assert_eq!(few.expect_err("one is missing").errno, Errno::EINVAL);

    let mut info = [0; legacy::ADDITION];
    info[..3].copy_from_slice(b"raw");
    put(&mut info, 32, 3);
    assert_eq!(legacy::addition(&info), Ok((Which::Raw, 48)));
}

/// The next kernel has the same tables, which count on from where they were.
#[test]
fn another_kernel_goes_on_with_it() {
    let mut world = World::new();
    world.load(&redirecting());
    replace(&mut world, true, FILTER6).expect("a good table");
    replace(&mut world, false, NAT).expect("a good table");
    replace(&mut world, false, FILTER).expect("a good table");
    let ping = || packet(ip("10.0.0.5"), ip(ROUTER), 1, &[8, 0, 0, 0, 0, 0, 0, 0], 2);
    let output = |world: &World| {
        let mut packet = datagram(to_udp(ROUTER, "10.0.0.5", 9));
        let meta = &mut Meta::default();
        world.hook(Hook::Output, &mut packet, meta, None, Some(&INSIDE))
    };
    // The first of two pings that the limit allows, and the first of every two
    // packets that go.
    assert_eq!(input(&world, ping(), &INSIDE), Outcome::Accept);
    assert_eq!(output(&world), Outcome::Drop);
    assert_eq!(arrives(&world), (ip("10.0.0.2"), 8080));
    let blobs = |world: &World| -> Vec<Vec<u8>> {
        let tables = world.ruleset.legacy.iter();
        tables
            .map(|table| table.blob().expect("the entries"))
            .collect()
    };
    let before = blobs(&world);
    world.go_on().expect("the next kernel goes on");
    assert!(blobs(&world) == before);
    assert_eq!(output(&world), Outcome::Accept);
    assert_eq!(output(&world), Outcome::Drop);
    assert_eq!(input(&world, ping(), &INSIDE), Outcome::Accept);
    assert_eq!(
        input(&world, ping(), &INSIDE),
        Outcome::Drop,
        "over the limit"
    );
    // The table keeps its place before that of `nft`, and a new one of that goes
    // before both.
    assert_eq!(arrives(&world), (ip("10.0.0.2"), 8080));
    let mut newer = Batch::named(family::IPV4, "newer");
    let redirect = expression("redir", |out| out.be32(1, 1));
    newer
        .table()
        .base("pre", "nat", (hook::PREROUTING, -100), ACCEPT)
        .rule("pre", &[common::load(1, &7_u16.to_be_bytes()), redirect]);
    world.load(&newer.end());
    assert_eq!(arrives(&world), (ip("192.0.2.1"), 7));
}

#[test]
fn a_record_that_lacks_something_is_no_table() {
    let world = with(false, FILTER);
    let pieces = world.record().expect("a record");
    let mut next = World::new();
    next.resume(&pieces).expect("the whole");
    // Without its last piece, nothing is left of the table.
    next.resume(&pieces[..1]).expect("the rest of the filter");
    assert!(next.ruleset.legacy.is_empty());
    let whole = pieces.last().expect("a piece");
    let first = net::netlink::messages(whole).next().expect("a message");
    let cut = vec![pieces[0].clone(), first.whole.to_vec()];
    assert!(next.resume(&cut).is_err(), "the entries are missing");
}

#[test]
fn programs_ask_for_revisions() {
    let ask = |v6: bool, name: &str, revision: u8, target: bool| {
        let mut asked = [0; legacy::REVISION];
        asked[..name.len()].copy_from_slice(name.as_bytes());
        asked[legacy::REVISION - 1] = revision;
        let refused = legacy::revision(v6, &asked, target).err();
        refused.map(|refused| refused.errno)
    };
    let (unknown, other) = (Some(Errno::ENOENT), Some(Errno::EPROTONOSUPPORT));
    assert_eq!(ask(false, "conntrack", 3, false), None);
    assert_eq!(ask(false, "conntrack", 4, false), other);
    assert_eq!(ask(false, "conntrack", 3, true), unknown);
    assert_eq!(ask(false, "MARK", 2, true), None);
    assert_eq!(ask(false, "icmp", 0, false), None);
    assert_eq!(ask(true, "icmp", 0, false), unknown);
    assert_eq!(ask(true, "icmp6", 0, false), None);
    for name in ["", "ERROR"] {
        assert_eq!(ask(false, name, 0, true), None);
        assert_eq!(ask(false, name, 1, true), other);
        assert_eq!(ask(false, name, 0, false), unknown);
    }

    let names = |v6, target| legacy::names(v6, target).collect::<Vec<_>>();
    let count = |names: &[&str], name| names.iter().filter(|&&one| one == name).count();
    assert_eq!(count(&names(false, false), "conntrack"), 3);
    assert_eq!(count(&names(false, false), "icmp6"), 0);
    assert_eq!(count(&names(true, false), "icmp6"), 1);
    assert_eq!(count(&names(true, true), "ERROR"), 1);
}
