//! The groups that a socket is in take option memory, of which it has
//! `optmem_max`, and `igmp_max_memberships` limits those of IPv4.

use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};

use cases::identity::expect;
use cases::namespaces::must;
use cases::networks::Machine;

const ENOMEM: i32 = 12;
const ENOBUFS: i32 = 105;
/// The sizes of Linux's `ipv6_mc_socklist` and `ip_mc_socklist`.
const GROUP6: usize = 56;
const GROUP4: usize = 48;

fn joins(join: impl Fn(u32) -> std::io::Result<()>) -> (usize, i32) {
    for at in 0..100_000 {
        if let Err(error) = join(at) {
            return (at as usize, error.raw_os_error().unwrap_or(0));
        }
    }
    (100_000, 0)
}

fn main() {
    let machine = Machine::new();
    machine.join("a", &machine, "b");
    machine.address("a", "10.4.0.1/24");
    let index = machine.index("a") as u32;
    let socket = |any| machine.on(|| must(UdpSocket::bind(any), "bind"));
    let group6 = |at: u32| Ipv6Addr::new(0xff15, 0, 0, 0, 0, 0, (at >> 16) as u16, at as u16);
    let group4 = |at: u32| Ipv4Addr::from(0xef04_0000 + at);

    let most: usize = machine.get("core/optmem_max").parse().unwrap();
    expect(most, 128 << 10, "optmem_max");
    let one = socket("[::]:0");
    let join = |at| one.join_multicast_v6(&group6(at), index);
    expect(joins(join), ((most - 1) / GROUP6, ENOMEM), "groups of IPv6");
    // What the socket leaves it can have again, and another has its own.
    must(one.leave_multicast_v6(&group6(7), index), "leave");
    must(join(99_999), "join");
    expect(join(7).is_err(), true, "one more");
    let other = socket("[::]:0");
    must(other.join_multicast_v6(&group6(7), index), "join");
    drop((one, other));

    let local = Ipv4Addr::new(10, 4, 0, 1);
    let one = socket("0.0.0.0:0");
    let join = |at| one.join_multicast_v4(&group4(at), &local);
    expect(joins(join), (20, ENOBUFS), "groups of IPv4");
    machine.set("ipv4/igmp_max_memberships", 100_000);
    machine.set("core/optmem_max", 4096);
    let one = socket("0.0.0.0:0");
    let join = |at| one.join_multicast_v4(&group4(at), &local);
    expect(joins(join), (4095 / GROUP4, ENOBUFS), "groups of IPv4");
    let one = socket("[::]:0");
    let join = |at| one.join_multicast_v6(&group6(at), index);
    expect(joins(join), (4095 / GROUP6, ENOMEM), "groups of IPv6");
}
