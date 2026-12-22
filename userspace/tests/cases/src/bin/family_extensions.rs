//! Extensions of iptables in the tables of bridges and of ARP: those that work
//! for any family do so for bridges as well, except targets, and ARP has the
//! ones that name it.

use std::net::UdpSocket;

use cases::identity::expect;
use cases::namespaces::must;
use cases::networks::{eventually, Machine};
use cases::nftables::*;
use cases::raw::{EINVAL, ENOENT};

const ARP: u8 = 3;
const BRIDGE: u8 = 7;
const ARP_OUTPUT: u32 = 1;

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

/// The match for packets with that mark.
fn has_mark(mark: u32) -> Vec<Vec<u8>> {
    extension("match", "mark", 1, &words(&[mark, u32::MAX, 0]))
}

fn set_mark(mark: u32) -> Vec<Vec<u8>> {
    extension("target", "MARK", 2, &words(&[mark, u32::MAX]))
}

fn chain(family: u8) -> Batch {
    let hook = if family == ARP { ARP_OUTPUT } else { OUTPUT };
    Batch::of_family(family)
        .table()
        .base("out", ("filter", hook, 0), ACCEPT)
}

fn main() {
    let machine = Machine::new();
    let socket = open(&machine);
    // Every packet, by `xt_statistic`: nth, of one.
    let each = [words(&[1, 0, 0, 0]), vec![0; 8]].concat();
    let comment = [&b"why"[..], &[0; 253]].concat();
    for (what, family, rule, error) in [
        ("a mark of a frame", BRIDGE, has_mark(1), 0),
        (
            "a comment",
            BRIDGE,
            extension("match", "comment", 0, &comment),
            0,
        ),
        (
            "each frame",
            BRIDGE,
            extension("match", "statistic", 0, &each),
            0,
        ),
        (
            "a length of a frame",
            BRIDGE,
            extension("match", "length", 0, &[0; 8]),
            ENOENT,
        ),
        ("a new mark of a frame", BRIDGE, set_mark(1), ENOENT),
        ("a mark in ARP", ARP, has_mark(1), EINVAL),
        ("a new mark in ARP", ARP, set_mark(1), 0),
    ] {
        let mut errors = chain(family).rule("out", &[rule]).send(&socket);
        expect(errors.pop(), Some(error), what);
        if error == 0 {
            Batch::of_family(family).forget().load(&machine);
        }
    }

    let other = Machine::new();
    expect(machine.add("bridge", "bridge", &[], &[]), 0, "a bridge");
    machine.join("port", &other, "far");
    expect(machine.enslave("port", "bridge"), 0, "a port");
    machine.raise("bridge");
    machine.address("bridge", "192.0.2.1/24");
    other.address("far", "192.0.2.2/24");
    chain(BRIDGE)
        .counter("unmarked")
        .counter("marked")
        .rule("out", &[has_mark(0), count("unmarked")])
        .rule("out", &[has_mark(7), count("marked")])
        .load(&machine);
    chain(ARP)
        .counter("marked")
        .rule("out", &[set_mark(7)])
        .rule("out", &[marked(7), count("marked")])
        .load(&machine);
    // The question for the address goes out by the bridge with its mark, and
    // the datagram after it without one.
    let sender = machine.on(|| must(UdpSocket::bind("192.0.2.1:0"), "a socket"));
    must(sender.send_to(b"hello", "192.0.2.2:9"), "a datagram");
    eventually("a marked question", || {
        packets_of_family(ARP, &machine, "marked") > 0
    });
    eventually("a marked frame", || {
        packets_of_family(BRIDGE, &machine, "marked") > 0
    });
    eventually("a frame without a mark", || {
        packets_of_family(BRIDGE, &machine, "unmarked") > 0
    });
}
