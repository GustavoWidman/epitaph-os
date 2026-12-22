//! Matches of iptables at the edges of what they can tell: packets that end
//! inside of their header, which a rule about it drops, packets of no
//! connection, the types of the addresses of IPv6, and the revisions that the
//! kernel says it has.

use std::net::{SocketAddr, UdpSocket};

use cases::identity::expect;
use cases::namespaces::must;
use cases::net::{connect, send, socket_of, AF_INET, SOCK_RAW};
use cases::netlink::{self, Request, NLMSG_ERROR, NLM_F_MULTI};
use cases::networks::{with, Machine};
use cases::nftables::*;
use cases::raw::{EINVAL, ENOENT};

const EPROTONOSUPPORT: i32 = 93;

const ARP: u8 = 3;
const IPV4: u8 = 2;
const IPV6: u8 = 10;
const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
/// Before anybody puts fragments together.
const FIRST: i32 = -500;
/// `NF_IP_PRI_RAW`, before connections are tracked.
const RAW: i32 = -300;

fn main() {
    ends_of_packets();
    no_connection();
    types_of_ipv6();
    revisions();
}

/// A machine with a link that nobody answers on.
fn alone() -> Machine {
    let machine = Machine::new();
    expect(machine.add("dummy", "link", &[], &[]), 0, "an interface");
    machine.raise("link");
    machine.address("link", "10.5.0.1/24");
    machine.address("link", "fd05::1/64");
    machine
}

/// What a match does with a packet.
#[derive(Clone, Debug, PartialEq)]
enum Fate {
    Holds,
    Not,
    /// It drops the packet by itself.
    Drops,
}

use Fate::*;

/// What becomes of the packets of `protocol` that `machine` sends with `send`
/// at a rule with `rule`.
fn judge(
    machine: &Machine,
    (family, protocol, priority): (u8, u8, i32),
    rule: Vec<Vec<u8>>,
    send: impl FnOnce(),
) -> Fate {
    let of = || cases::nftables::protocol(protocol);
    Batch::of_family(family)
        .table()
        .base("early", ("filter", OUTPUT, RAW), ACCEPT)
        .base("out", ("filter", OUTPUT, priority), ACCEPT)
        .counter("holds")
        .counter("on")
        .rule("early", &[to_port(UDP, UNTRACKED), untracked()])
        .rule_for("out", protocol, &[of(), rule, count("holds")])
        .rule("out", &[of(), count("on")])
        .load(machine);
    send();
    let [holds, on] = ["holds", "on"].map(|name| packets_of_family(family, machine, name));
    Batch::of_family(family).forget().load(machine);
    match (holds, on) {
        (1, 1) => Holds,
        (0, 1) => Not,
        (0, 0) => Drops,
        counts => cases::fail(format!("the counts {counts:?} of one packet")),
    }
}

/// The port that packets to are of no connection.
const UNTRACKED: u16 = 7201;

/// Sends `upper` as what a datagram of IPv4 has from `offset` on, of which
/// more follows if `more`.
fn send_part(machine: &Machine, protocol: u8, upper: &[u8], offset: u16, more: bool) {
    /// `IPPROTO_RAW`
    const WHOLE: i32 = 255;
    let raw = machine.on(|| must(socket_of(AF_INET, SOCK_RAW, WHOLE), "a raw socket"));
    let to: SocketAddr = "10.5.0.9:0".parse().unwrap();
    must(connect(&raw, to), "connect");
    let mut header = [0; 20];
    header[0] = 0x45;
    header[5] = 7;
    header[6..8].copy_from_slice(&((offset / 8) | (u16::from(more) << 13)).to_be_bytes());
    header[8] = 64;
    header[9] = protocol;
    header[16..].copy_from_slice(&[10, 5, 0, 9]);
    // The one who sends hears of a rule that drops it.
    let _ = send(&raw, &[&header, upper].concat(), 0);
}

fn ends_of_packets() {
    let machine = alone();
    const SYN: u8 = 2;
    const LARGEST: u8 = 2;
    const SCALE: u8 = 3;
    let port = 80u16.to_ne_bytes();
    // `struct xt_tcp`: any ports, and an option.
    let tcp = |option: u8| {
        let info = [0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff, option, 0, 0, 0];
        extension("match", "tcp", 0, &info)
    };
    // `struct xt_udp`, the same.
    let udp = || {
        let info = [0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff, 0, 0, 0, 0];
        extension("match", "udp", 0, &info)
    };
    // `struct ipt_icmp`: a type with any code.
    let icmp = || extension("match", "icmp", 0, &[8, 0, 0xff, 0]);
    // `struct xt_multiport_v1`: one destination port.
    let multiport = || {
        let mut info = [0; 48];
        info[..2].copy_from_slice(&[1, 1]);
        info[2..4].copy_from_slice(&port);
        extension("match", "multiport", 1, &info)
    };
    // One with an option of four bytes.
    let mut segment = vec![0, 1, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, SYN, 1, 0];
    segment.extend([0, 0, 0, 0, LARGEST, 4, 5, 0xb4]);
    let short = [&segment[..12], &[0x40], &segment[13..]].concat();
    let datagram = [0, 1, 0, 80, 0, 8, 0, 0];
    let echo = [8, 0, 0xf7, 0xff, 0, 0, 0, 0];
    for (what, protocol, rule, upper, offset, more, fate) in [
        ("a segment", TCP, tcp(0), &segment[..], 0, false, Holds),
        (
            "half a header",
            TCP,
            tcp(0),
            &segment[..19],
            0,
            false,
            Drops,
        ),
        ("an option", TCP, tcp(LARGEST), &segment, 0, false, Holds),
        ("another option", TCP, tcp(SCALE), &segment, 0, false, Not),
        (
            "half an option",
            TCP,
            tcp(SCALE),
            &segment[..22],
            0,
            false,
            Drops,
        ),
        ("a short header", TCP, tcp(SCALE), &short, 0, false, Drops),
        ("one nobody looks at", TCP, tcp(0), &short, 0, false, Holds),
        ("a fragment", TCP, tcp(0), &segment, 0, true, Holds),
        ("the next one", TCP, tcp(0), &segment, 24, false, Not),
        (
            "one over the header",
            TCP,
            tcp(0),
            &segment,
            8,
            false,
            Drops,
        ),
        ("a datagram", UDP, udp(), &datagram, 0, false, Holds),
        (
            "half a datagram",
            UDP,
            udp(),
            &datagram[..7],
            0,
            false,
            Drops,
        ),
        ("the rest of one", UDP, udp(), &datagram, 8, false, Not),
        ("an echo", ICMP, icmp(), &echo, 0, false, Holds),
        ("half an echo", ICMP, icmp(), &echo[..7], 0, false, Drops),
        ("the rest of one", ICMP, icmp(), &echo, 8, false, Not),
        ("ports", TCP, multiport(), &segment[..4], 0, false, Holds),
        (
            "half the ports",
            TCP,
            multiport(),
            &segment[..3],
            0,
            false,
            Drops,
        ),
        ("no ports", TCP, multiport(), &segment, 24, false, Not),
    ] {
        let found = judge(&machine, (IPV4, protocol, FIRST), rule, || {
            send_part(&machine, protocol, upper, offset, more);
        });
        expect(found, fate, what);
    }
}

fn no_connection() {
    /// `XT_CONNTRACK_*`
    const STATE: u16 = 1;
    const PROTOCOL: u16 = 2;
    const STATUS: u16 = 0x40;
    /// `XT_CONNTRACK_STATE_UNTRACKED`
    const OF_NONE: u16 = 1 << 8;
    let machine = alone();
    let socket = machine.on(|| must(UdpSocket::bind("10.5.0.1:0"), "a socket"));
    // `struct xt_conntrack_mtinfo3`: what counts, what is inverted of it,
    // states and statuses. The protocol is that of others.
    let rule = |flags: u16, inverted: u16, states: u16| {
        let mut info = [0; 168];
        for (at, value) in [(146, flags), (148, inverted), (150, states)] {
            info[at..at + 2].copy_from_slice(&value.to_ne_bytes());
        }
        info[136..138].copy_from_slice(&u16::from(TCP).to_ne_bytes());
        extension("match", "conntrack", 3, &info)
    };
    for (what, port, rule, fate) in [
        ("no connection", UNTRACKED, rule(STATE, 0, OF_NONE), Holds),
        (
            "some connection",
            UNTRACKED,
            rule(STATE, STATE, OF_NONE),
            Not,
        ),
        (
            "the protocol of none",
            UNTRACKED,
            rule(STATE | PROTOCOL, 0, OF_NONE),
            Holds,
        ),
        ("only that", UNTRACKED, rule(PROTOCOL, PROTOCOL, 0), Not),
        ("no status of none", UNTRACKED, rule(STATUS, 0, 0), Not),
        ("the protocol", 9, rule(PROTOCOL, 0, 0), Not),
        ("another protocol", 9, rule(PROTOCOL, PROTOCOL, 0), Holds),
        ("no status", 9, rule(STATUS, 0, 0), Not),
        ("not no status", 9, rule(STATUS, STATUS, 0), Holds),
    ] {
        let found = judge(&machine, (IPV4, UDP, 0), rule, || {
            must(socket.send_to(b"hello", ("10.5.0.9", port)), "a datagram");
        });
        expect(found, fate, what);
    }
}

fn types_of_ipv6() {
    /// `XT_ADDRTYPE_*`
    const UNICAST: u16 = 1 << 1;
    const LOCAL: u16 = 1 << 2;
    const MULTICAST: u16 = 1 << 5;
    const UNREACHABLE: u16 = 1 << 7;
    const INVERTED: u32 = 2;
    let machine = alone();
    let socket = machine.on(|| must(UdpSocket::bind("[fd05::1]:0"), "a socket"));
    for (to, types, holds) in [
        ("fd05::1", UNICAST, true),
        ("fd05::1", LOCAL, true),
        ("fd05::1", UNICAST | LOCAL, true),
        ("fd05::1", MULTICAST | LOCAL, false),
        ("fd05::9", UNICAST, true),
        ("fd05::9", LOCAL, false),
        ("fd05::9", UNICAST | LOCAL, false),
        ("fd05::9", LOCAL | UNREACHABLE, false),
        ("ff05::9", MULTICAST, true),
        ("ff05::9", UNICAST, false),
        ("ff05::9", MULTICAST | UNICAST, false),
    ] {
        for (flags, holds) in [(0, holds), (INVERTED, !holds)] {
            // `struct xt_addrtype_info_v1`, about the destination.
            let info = [&[0; 2], &types.to_ne_bytes()[..], &flags.to_ne_bytes()].concat();
            let rule = extension("match", "addrtype", 1, &info);
            let found = judge(&machine, (IPV6, UDP, 0), rule, || {
                must(socket.send_to(b"hello", (to, 9)), "a datagram");
            });
            let fate = if holds { Holds } else { Not };
            expect(found, fate, &format!("{to} of {types:#x} by {flags}"));
        }
    }
}

/// The last revision of an extension, as the answer says to whoever asks for
/// one, or the error.
fn last(machine: &Machine, family: u8, name: &str, revision: u32, target: u32) -> Result<u32, i32> {
    /// `NFNL_SUBSYS_NFT_COMPAT`, and its only message.
    const GET: u16 = 11 << 8;
    let socket = open(machine);
    let name = [name.as_bytes(), b"\0"].concat();
    let attributes = [
        (1, &name[..]),
        (2, &revision.to_be_bytes()),
        (3, &target.to_be_bytes()),
    ];
    let request = Request::new(GET, 0, 5, &[family, 0, 0, 0]);
    with(request, &attributes).send(&socket);
    let answer = netlink::receive(&socket).remove(0);
    if answer.kind == NLMSG_ERROR {
        return Err(-answer.error().0);
    }
    expect(answer.kind, GET, "the type of an answer");
    expect(answer.flags, NLM_F_MULTI, "the flags of an answer");
    expect(answer.attr(4, 1), Some(name), "the name in an answer");
    let last = answer.attr(4, 2).expect("a revision");
    Ok(u32::from_be_bytes(last.try_into().unwrap()))
}

fn revisions() {
    let machine = Machine::new();
    for (family, name, revision, target, wanted) in [
        (IPV4, "conntrack", 1, 0, Ok(3)),
        (IPV4, "conntrack", 3, 0, Ok(3)),
        (IPV4, "conntrack", 0, 0, Err(EPROTONOSUPPORT)),
        // Only 1 stands for a target.
        (IPV4, "conntrack", 1, 2, Ok(3)),
        (IPV4, "conntrack", 1, 1, Err(ENOENT)),
        (IPV4, "nothing", 0, 0, Err(ENOENT)),
        (IPV4, "addrtype", 0, 0, Ok(1)),
        (IPV6, "addrtype", 0, 0, Err(EPROTONOSUPPORT)),
        (IPV6, "addrtype", 1, 0, Ok(1)),
        (ARP, "MARK", 2, 1, Ok(2)),
        (INET, "conntrack", 1, 0, Err(EINVAL)),
    ] {
        let found = last(&machine, family, name, revision, target);
        expect(found, wanted, &format!("{name} {revision} of {family}"));
    }
}
