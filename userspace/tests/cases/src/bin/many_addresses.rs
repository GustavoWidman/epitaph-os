//! An interface with thousands of addresses, as one that has those of every
//! service of a cluster: they come, and go with it or with the first of their
//! subnet, in a time that grows with their number and not faster. The routes
//! that they brought go too, and those of other addresses stay.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use cases::identity::expect;
use cases::kernel_log::spares_its_stack;
use cases::net::AF_INET;
use cases::netlink::*;
use cases::networks::*;

const ADDRESSES: u32 = 3000;
/// Far more than it takes on a slow machine, and less than a step for each
/// pair of addresses for each of them takes on a fast one.
const PATIENCE: Duration = Duration::from_secs(5);
const FIRST: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);

fn main() {
    spares_its_stack(|| {
        apart();
        of_one_subnet();
    });
}

/// The IPv4 routes in every table that leave by interface `index`.
fn routes(machine: &Machine, index: i32) -> usize {
    let mut body = route_dump();
    body[0] = AF_INET as u8;
    let request = Request::new(RTM_GETROUTE, NLM_F_DUMP, 3, &body);
    let routes = dump(&machine.netlink, request, RTM_NEWROUTE, 3);
    let leaves =
        |route: &&Message| route.attr(12, RTA_OIF).as_deref() == Some(&index.to_ne_bytes());
    routes.iter().filter(leaves).count()
}

fn crowd(machine: &Machine, length: u8) -> i32 {
    expect(machine.add("dummy", "crowd", &[], &[]), 0, "an interface");
    machine.raise("crowd");
    for n in 0..ADDRESSES {
        let address = Ipv4Addr::from(u32::from(FIRST) + n);
        machine.address("crowd", &format!("{address}/{length}"));
    }
    machine.index("crowd")
}

fn soon(what: &str, change: impl FnOnce() -> i32) {
    let start = Instant::now();
    expect(change(), 0, what);
    let took = start.elapsed();
    expect(took < PATIENCE, true, &format!("{what} in {took:?}"));
}

/// Each address is a subnet of its own.
fn apart() {
    let machine = Machine::new();
    machine.address("lo", "10.64.0.1/32");
    let index = crowd(&machine, 32);
    expect(routes(&machine, index), ADDRESSES as usize, "local routes");
    soon("an interface deleted", || machine.remove("crowd"));
    expect(routes(&machine, index), 0, "routes of nothing");
    let lo = machine.index("lo");
    expect(
        routes(&machine, lo) > 0,
        true,
        "a route of the same address",
    );
}

/// All addresses are of one subnet, and go with the first.
fn of_one_subnet() {
    let machine = Machine::new();
    let index = crowd(&machine, 16);
    machine.address("crowd", "10.65.0.1/24");
    let body = ifaddrmsg(AF_INET as u8, 16, 0, index);
    let first = [(IFA_LOCAL, &FIRST.octets()[..])];
    soon("the first address deleted", || {
        machine.ask(RTM_DELADDR, 0, &body, &first)
    });
    // The local, broadcast and prefix routes of the other subnet.
    expect(routes(&machine, index), 3, "routes that are left");
}
