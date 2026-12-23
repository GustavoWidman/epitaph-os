//! IPv6 routes that last for some time. Thousands that end at once are all
//! gone soon, and one that takes the place of such a route stays.

use std::net::Ipv6Addr;
use std::thread;
use std::time::Duration;

use cases::identity::expect;
use cases::net::AF_INET6;
use cases::netlink::*;
use cases::networks::*;

/// More than the kernel takes at a time.
const ROUTES: u32 = 3000;
const RTA_METRICS: u16 = 8;
const RTAX_MTU: u16 = 2;

fn main() {
    let machine = Machine::new();
    expect(machine.add("dummy", "many", &[], &[]), 0, "an interface");
    machine.raise("many");

    let kept = Ipv6Addr::from((0xfd78 << 112) + 1);
    machine.routes_with("many", [(kept.into(), Some((RTA_EXPIRES, 1)))]);
    let index = machine.index("many").to_ne_bytes();
    let mut body = rtmsg(AF_INET6 as u8, 128);
    (body[6], body[7]) = (0, RTN_UNICAST);
    let metrics = nest(&[(RTAX_MTU, &1400u32.to_ne_bytes())]);
    let attributes: [(u16, &[u8]); 3] = [
        (RTA_DST, &kept.octets()),
        (RTA_OIF, &index),
        (RTA_METRICS, &metrics),
    ];
    let flags = NLM_F_CREATE | NLM_F_REPLACE;
    let code = machine.ask(RTM_NEWROUTE, flags, &body, &attributes);
    expect(code, 0, "a route in the place of one that ends");

    let many = |n: u32| Ipv6Addr::from((0xfd77 << 112) + u128::from(n));
    let lasting = (0..ROUTES).map(|n| (many(n).into(), Some((RTA_EXPIRES, 3))));
    machine.routes_with("many", lasting);
    expect(leads(&machine, many(ROUTES - 1)), true, "the last route");
    thread::sleep(Duration::from_secs(2));
    eventually("the end of the routes", || count(&machine, many) == 0);

    thread::sleep(Duration::from_millis(100));
    expect(leads(&machine, kept), true, "the route that took a place");
}

/// To how many of the destinations packets go.
fn count(machine: &Machine, to: impl Fn(u32) -> Ipv6Addr) -> u32 {
    (0..ROUTES).filter(|&n| leads(machine, to(n))).count() as u32
}

fn leads(machine: &Machine, to: Ipv6Addr) -> bool {
    let request = Request::new(RTM_GETROUTE, 0, 7, &rtmsg(AF_INET6 as u8, 128));
    let request = request.attr(RTA_DST, &to.octets());
    request.send(&machine.netlink);
    receive(&machine.netlink).remove(0).kind == RTM_NEWROUTE
}
