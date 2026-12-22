//! Matches of iptables at the edges of what they can tell: packets that end
//! inside of their header, which a rule about it drops.

use std::net::SocketAddr;

use cases::identity::expect;
use cases::namespaces::must;
use cases::net::{connect, send, socket_of, AF_INET, SOCK_RAW};
use cases::networks::Machine;
use cases::nftables::*;

const IPV4: u8 = 2;
const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
/// Before anybody puts fragments together.
const FIRST: i32 = -500;

fn main() {
    ends_of_packets();
}

/// A machine with a link that nobody answers on.
fn alone() -> Machine {
    let machine = Machine::new();
    expect(machine.add("dummy", "link", &[], &[]), 0, "an interface");
    machine.raise("link");
    machine.address("link", "10.5.0.1/24");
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
        .base("out", ("filter", OUTPUT, priority), ACCEPT)
        .counter("holds")
        .counter("on")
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
