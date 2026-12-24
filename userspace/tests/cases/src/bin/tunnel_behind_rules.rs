//! Streams through a WireGuard tunnel that runs by a VLAN of a bridge, to a
//! machine behind its other end, with rules of nftables on the way in and out
//! of the bridge, the VLAN and the tunnel, as deep as rules may lead.

use std::path::Path;

use cases::identity::expect;
use cases::networks::{Machine, IFLA_LINK};
use cases::nftables::*;
use cases::wireguard::End;

const LENGTH: usize = 2_000_000;
const ALL_HOOKS: [u32; 5] = [PREROUTING, INPUT, FORWARD, OUTPUT, POSTROUTING];

/// Gives `machine` the VLAN 10, with `address`, on a bridge with the port
/// `wire`.
fn bridge(machine: &Machine, address: &str) {
    expect(machine.add("bridge", "bridge", &[], &[]), 0, "a bridge");
    expect(machine.enslave("wire", "bridge"), 0, "a port");
    machine.raise("bridge");
    let lower = machine.index("bridge").to_ne_bytes();
    let id = 10u16.to_ne_bytes();
    let made = machine.add("vlan", "vlan", &[(1, &id)], &[(IFLA_LINK, &lower)]);
    expect(made, 0, "a VLAN");
    machine.raise("vlan");
    machine.address("vlan", address);
}

/// Rules on every hook of `machine`, those of IP for the frames that cross
/// its bridge too.
fn rules(machine: &Machine) {
    // Linux has these switches once br_netfilter is loaded.
    if Path::new("/proc/sys/net/bridge").exists() {
        for calls in ["ip", "ip6"] {
            machine.set(&format!("bridge/bridge-nf-call-{calls}tables"), 1);
        }
    }
    for family in [INET, BRIDGE] {
        deep_rules(family, &ALL_HOOKS).load(machine);
    }
}

fn main() {
    let (near, far, behind) = (Machine::new(), Machine::new(), Machine::new());
    near.join("wire", &far, "wire");
    bridge(&near, "10.7.0.1/24");
    bridge(&far, "10.7.0.2/24");
    far.join("inner", &behind, "outer");
    far.address("inner", "10.9.0.1/24");
    behind.address("outer", "10.9.0.2/24");
    behind.route("10.8.0.0/24", "10.9.0.1");
    far.set("ipv4/ip_forward", 1);

    let near = End::new(near, [1; 32], &["10.8.0.1/24"]);
    let far = End::new(far, [2; 32], &["10.8.0.2/24"]);
    let beyond = ["10.8.0.2/32", "10.9.0.0/24"];
    near.befriend(&far.key, Some("10.7.0.2:51820"), &beyond);
    far.befriend(&near.key, Some("10.7.0.1:51820"), &["10.8.0.1/32"]);
    near.machine.route("10.9.0.0/24", "10.8.0.2");
    rules(&near.machine);
    rules(&far.machine);

    near.reaches(&far, "10.8.0.2");
    near.machine.streams(&behind, "10.9.0.2", LENGTH);
    behind.streams(&near.machine, "10.8.0.1", LENGTH);
    for machine in [&near.machine, &far.machine] {
        for family in [INET, BRIDGE] {
            let came = packets_of_family(family, machine, "last");
            expect(came > 0, true, "packets past all chains");
        }
    }
}
