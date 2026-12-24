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

const ARP_OUTPUT: u32 = 1;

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

    deep_rules(INET, &[OUTPUT, POSTROUTING]).load(&machine);
    Batch::named(INET, "nat")
        .table()
        .base("nat", ("nat", POSTROUTING, SOURCE), ACCEPT)
        .rule("nat", &[masquerade()])
        .load(&machine);
    deep_rules(ARP, &[ARP_OUTPUT]).load(&machine);
    deep_rules(BRIDGE, &[OUTPUT, POSTROUTING]).load(&machine);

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
