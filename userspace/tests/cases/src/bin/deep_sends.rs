//! The longest ways a datagram takes from its socket to a wire: to a neighbor
//! that has to be asked for, by a VLAN or by a bridge, through the rules of
//! IP, of ARP and of the bridge, which lead as deep as rules may, and through
//! those of IP once more from the bridge. The kernel must have room to spare.

use std::net::UdpSocket;
use std::path::Path;
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::expect;
use cases::kernel_log::KernelLog;
use cases::namespaces::must;
use cases::networks::{eventually, Machine, IFLA_LINK};
use cases::nftables::*;

const ARP: u8 = 3;
const BRIDGE: u8 = 7;
const ARP_OUTPUT: u32 = 1;
/// The most jumps there may be on the way of a packet.
const JUMPS: usize = 15;

/// Rules of `family` that lead from each of `hooks` through [`JUMPS`] chains
/// to one with a counter, that goes by the state of a connection and by a
/// match of iptables where `family` has those.
fn deep(family: u8, hooks: &[u32]) -> Batch {
    let each = [1u32, 0, 0, 0, 0, 0].map(u32::to_ne_bytes).concat();
    let mut batch = Batch::of_family(family).table().counter("last");
    for number in (1..=JUMPS).rev() {
        let name = format!("chain{number}");
        batch = batch.chain(&name);
        if number < JUMPS {
            let next = format!("chain{}", number + 1);
            batch = batch.rule(&name, &[verdict(JUMP, &next)]);
            continue;
        }
        if family == INET {
            batch = batch.rule(&name, &[in_state(!0), count("last")]);
        }
        if family != ARP {
            let each = extension("match", "statistic", 0, &each);
            batch = batch.rule(&name, &[each]);
        }
        batch = batch.rule(&name, &[count("last")]);
    }
    for hook in hooks {
        let name = format!("base{hook}");
        batch = batch
            .base(&name, ("filter", *hook, 0), ACCEPT)
            .rule(&name, &[verdict(JUMP, "chain1")]);
    }
    batch
}

/// Sends a datagram from a thread of its own, whose stack in the kernel the
/// log tells of once it is gone.
fn send(machine: &Machine, from: &str, to: &'static str) {
    let socket = machine.on(|| must(UdpSocket::bind(from), "a socket"));
    let sender = thread::spawn(move || {
        must(socket.send_to(b"hello", to), to);
    });
    must(sender.join().map_err(|_| "it panicked"), to);
}

fn main() {
    let machine = Machine::new();
    let other = Machine::new();
    expect(machine.add("bridge", "bridge", &[], &[]), 0, "a bridge");
    machine.join("port", &other, "far");
    expect(machine.enslave("port", "bridge"), 0, "a port");
    machine.raise("bridge");
    machine.address("bridge", "192.0.2.1/24");
    machine.address("bridge", "2001:db8::1/64");
    let lower = machine.index("bridge").to_ne_bytes();
    let id = 10u16.to_ne_bytes();
    let made = machine.add("vlan", "vlan", &[(1, &id)], &[(IFLA_LINK, &lower)]);
    expect(made, 0, "a VLAN");
    machine.raise("vlan");
    machine.address("vlan", "198.51.100.1/24");
    // Linux has these switches once br_netfilter is loaded.
    if Path::new("/proc/sys/net/bridge").exists() {
        for calls in ["ip", "ip6", "arp"] {
            machine.set(&format!("bridge/bridge-nf-call-{calls}tables"), 1);
        }
    }

    deep(INET, &[OUTPUT, POSTROUTING]).load(&machine);
    Batch::named(INET, "nat")
        .table()
        .base("nat", ("nat", POSTROUTING, SOURCE), ACCEPT)
        .rule("nat", &[masquerade()])
        .load(&machine);
    deep(ARP, &[ARP_OUTPUT]).load(&machine);
    deep(BRIDGE, &[OUTPUT, POSTROUTING]).load(&machine);

    let mut log = KernelLog::from_now();
    for (from, to) in [
        ("192.0.2.1:0", "192.0.2.2:9"),
        ("[2001:db8::1]:0", "[2001:db8::2]:9"),
        ("198.51.100.1:0", "198.51.100.2:9"),
    ] {
        send(&machine, from, to);
    }
    for family in [ARP, BRIDGE] {
        eventually("a question past all chains", || {
            packets_of_family(family, &machine, "last") > 0
        });
    }
    // A thread gives its stack back a moment after it was waited for.
    thread::sleep(Duration::from_millis(50));
    if let Some(left) = log.short_stacks().first() {
        fail(format!(
            "a thread left {left} bytes of its stack in the kernel"
        ));
    }
}
