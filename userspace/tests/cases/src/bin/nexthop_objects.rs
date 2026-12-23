//! Nexthop objects on a machine with a link to each of two others: a single
//! one, a group and a black hole, for IPv4 and IPv6. Routes that name one go
//! where it leads and say so, follow it when it is replaced or a group loses
//! a member, and go with it; so do the nexthops of a link that goes down or
//! loses its carrier. Listeners hear of what a request changes, and a
//! request that asks for what cannot be is refused with a reason. The routes
//! by a large group take little memory each and tell of all its members.

use cases::fail;
use cases::identity::expect;
use cases::memory::available;
use cases::namespaces::must;
use cases::net::{set_int, AF_INET, AF_INET6};
use cases::netlink::{self, *};
use cases::networks::*;
use cases::raw::{EEXIST, EINVAL, ENOENT};

const ENETDOWN: i32 = 100;
const ENETUNREACH: i32 = 101;
const RTM_NEWNEXTHOP: u16 = 104;
const RTM_DELNEXTHOP: u16 = 105;
const RTM_GETNEXTHOP: u16 = 106;
const RTNLGRP_NEXTHOP: i32 = 32;

const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_BLACKHOLE: u16 = 4;
const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;
const NHA_GROUPS: u16 = 9;

const RTA_MULTIPATH: u16 = 9;
const RTA_VIA: u16 = 18;
const RTA_NH_ID: u16 = 30;
const RTN_BLACKHOLE: u8 = 6;
const RTNH_F_ONLINK: u8 = 4;
const PROTO_STATIC: u8 = 4;

const SOL_NETLINK: i32 = 270;
const NETLINK_ADD_MEMBERSHIP: i32 = 1;

fn body(family: i32) -> [u8; 8] {
    [family as u8, 0, PROTO_STATIC, 0, 0, 0, 0, 0]
}

/// The members of a group, `struct nexthop_grp`.
fn members(members: &[(u32, u8)]) -> Vec<u8> {
    let entry =
        |&(id, weight): &(u32, u8)| [&id.to_ne_bytes()[..], &[weight - 1, 0, 0, 0]].concat();
    members.iter().flat_map(entry).collect()
}

/// A machine whose links `left` and `right` lead to two others.
struct Fork {
    here: Machine,
    there: [Machine; 2],
}

impl Fork {
    fn new() -> Fork {
        let fork = Fork {
            here: Machine::new(),
            there: [Machine::new(), Machine::new()],
        };
        for (net, name) in [(1, "left"), (2, "right")] {
            let other = &fork.there[net - 1];
            fork.here.join(name, other, "up");
            fork.here.address(name, &format!("10.{net}.0.1/24"));
            fork.here.address(name, &format!("fd0{net}::1/64"));
            other.address("up", &format!("10.{net}.0.2/24"));
            other.address("up", &format!("fd0{net}::2/64"));
        }
        fork
    }

    /// Asks for nexthop `id` by the gateway `via` on `link`.
    fn single(&self, flags: u16, id: u32, link: &str, via: &str) -> i32 {
        let (family, gateway) = octets(via.parse().unwrap());
        let index = self.here.index(link).to_ne_bytes();
        let attributes = [
            (NHA_ID, &id.to_ne_bytes()[..]),
            (NHA_OIF, &index),
            (NHA_GATEWAY, &gateway),
        ];
        let body = body(family.into());
        self.here.ask(RTM_NEWNEXTHOP, flags, &body, &attributes)
    }

    fn group(&self, flags: u16, id: u32, of: &[(u32, u8)]) -> i32 {
        let attributes = [(NHA_ID, &id.to_ne_bytes()[..]), (NHA_GROUP, &members(of))];
        self.here.ask(RTM_NEWNEXTHOP, flags, &body(0), &attributes)
    }

    fn delete(&self, id: u32) -> i32 {
        let id = id.to_ne_bytes();
        self.here.ask(RTM_DELNEXTHOP, 0, &[0; 8], &[(NHA_ID, &id)])
    }

    /// The ids of the nexthops that a dump with `filter` lists.
    fn ids(&self, family: i32, filter: &[(u16, &[u8])]) -> Vec<u32> {
        let mut body = [0; 8];
        body[0] = family as u8;
        let request = with(Request::new(RTM_GETNEXTHOP, NLM_F_DUMP, 5, &body), filter);
        dump(&self.here.netlink, request, RTM_NEWNEXTHOP, 5)
            .iter()
            .map(|found| word(&found.attr(8, NHA_ID).expect("an id")))
            .collect()
    }

    fn get(&self, id: u32) -> Message {
        let id = id.to_ne_bytes();
        let request = Request::new(RTM_GETNEXTHOP, 0, 6, &[0; 8]).attr(NHA_ID, &id);
        request.send(&self.here.netlink);
        netlink::receive(&self.here.netlink).remove(0)
    }

    /// Adds a route to `to` by nexthop `id`.
    fn route(&self, to: &str, id: u32) -> i32 {
        let id = id.to_ne_bytes();
        self.here
            .try_route(RTN_UNICAST, to, "", &[(RTA_NH_ID, &id)])
    }

    /// The route to `to` as a dump has it.
    fn listed(&self, to: &str) -> Option<Message> {
        let (family, bytes) = octets(prefix(to).0);
        let mut body = route_dump();
        body[0] = family;
        let request = Request::new(RTM_GETROUTE, NLM_F_DUMP, 8, &body);
        dump(&self.here.netlink, request, RTM_NEWROUTE, 8)
            .into_iter()
            .find(|route| route.attr(12, RTA_DST).as_ref() == Some(&bytes))
    }

    /// Where a packet to `to` goes: the name of the link, or the errno.
    fn way(&self, to: &str) -> Result<&str, i32> {
        let (family, bytes) = octets(to.parse().unwrap());
        let mut body = rtmsg(family, bytes.len() as u8 * 8);
        body[4..].fill(0);
        Request::new(RTM_GETROUTE, 0, 7, &body)
            .attr(RTA_DST, &bytes)
            .send(&self.here.netlink);
        let answer = netlink::receive(&self.here.netlink).remove(0);
        if answer.kind == NLMSG_ERROR {
            return Err(-answer.error().0);
        }
        let oif = word(&answer.attr(12, RTA_OIF).expect("an interface")) as i32;
        Ok(["left", "right"]
            .into_iter()
            .find(|name| self.here.index(name) == oif)
            .unwrap_or("another"))
    }
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes(bytes.try_into().expect("four bytes"))
}

/// Routes of both families follow their nexthops.
fn routes() {
    for (family, to, host, vias) in [
        (AF_INET, "10.9.0.0/16", "10.9.0.1", ["10.1.0.2", "10.2.0.2"]),
        (AF_INET6, "fd09::/64", "fd09::1", ["fd01::2", "fd02::2"]),
    ] {
        let fork = Fork::new();
        let [left, right] = ["left", "right"].map(|name| fork.here.index(name).to_ne_bytes());
        let listener = fork.here.on(|| netlink::open(0));
        let joined = set_int(
            &listener,
            SOL_NETLINK,
            NETLINK_ADD_MEMBERSHIP,
            RTNLGRP_NEXTHOP,
        );
        must(joined, "NETLINK_ADD_MEMBERSHIP");
        let heard = |kind: u16, id: u32| {
            let message = netlink::receive(&listener).remove(0);
            let got = (message.kind, message.attr(8, NHA_ID).map(|id| word(&id)));
            expect(got, (kind, Some(id)), "what a listener hears");
            message
        };
        let gateway = octets(vias[0].parse().unwrap()).1;

        expect(fork.single(CREATE, 7, "left", vias[0]), 0, "a nexthop");
        let told = heard(RTM_NEWNEXTHOP, 7);
        let got = fork.get(7);
        expect(&told.body, &got.body, "what is told and what is asked for");
        // Its family, that it is on the link, and who added it.
        let want = [family as u8, 253, PROTO_STATIC, 0, 0, 0, 0, 0];
        expect(&got.body[..8], &want[..], "the header of a nexthop");
        expect(got.attr(8, NHA_OIF), Some(left.to_vec()), "its interface");
        expect(
            got.attr(8, NHA_GATEWAY),
            Some(gateway.clone()),
            "its gateway",
        );
        expect(fork.single(CREATE, 7, "left", vias[0]), -EEXIST, "it again");

        expect(fork.route(to, 7), 0, "a route by a nexthop");
        expect(fork.way(host), Ok("left"), "its way");
        let route = fork.listed(to).expect("the route");
        let id = route.attr(12, RTA_NH_ID).map(|id| word(&id));
        expect(id, Some(7), "the nexthop of a route");
        expect(
            route.attr(12, RTA_OIF),
            Some(left.to_vec()),
            "its interface",
        );
        expect(route.attr(12, 5), Some(gateway), "its gateway");

        let replace = NLM_F_REPLACE;
        expect(fork.single(replace, 7, "right", vias[1]), 0, "another way");
        heard(RTM_NEWNEXTHOP, 7);
        expect(fork.way(host), Ok("right"), "the way of the new one");
        expect(
            fork.single(replace, 8, "left", vias[0]),
            -ENOENT,
            "one not there",
        );

        expect(fork.single(CREATE, 8, "left", vias[0]), 0, "a second one");
        heard(RTM_NEWNEXTHOP, 8);
        expect(fork.group(CREATE, 20, &[(7, 1), (8, 3)]), 0, "a group");
        let group = heard(RTM_NEWNEXTHOP, 20);
        expect(group.body[0], 0, "the family of a group");
        let of = Some(members(&[(7, 1), (8, 3)]));
        expect(group.attr(8, NHA_GROUP), of, "the members");
        let id = 20u32.to_ne_bytes();
        let change = Request::new(RTM_NEWROUTE, NLM_F_ACK | NLM_F_REPLACE, 9, &{
            let (address, length) = prefix(to);
            let mut body = rtmsg(octets(address).0, length);
            body[6] = 0;
            body
        });
        let change = change
            .attr(RTA_DST, &octets(prefix(to).0).1)
            .attr(RTA_NH_ID, &id);
        let changed = ask(&fork.here.netlink, change, RTM_NEWROUTE, 9);
        expect(changed, 0, "the route by the group");
        let route = fork.listed(to).expect("the route");
        let hops = route.attr(12, RTA_MULTIPATH).expect("several hops");
        let first = i32::from_ne_bytes(hops[4..8].try_into().unwrap());
        expect(first.to_ne_bytes(), right, "the interface of the first hop");
        expect(hops[3], 0, "its weight, less one");

        expect(fork.ids(0, &[]), vec![7, 8, 20], "all nexthops");
        expect(fork.ids(family, &[]), vec![7, 8], "those of the family");
        expect(fork.ids(0, &[(NHA_OIF, &left)]), vec![8], "those of a link");
        expect(fork.ids(0, &[(NHA_GROUPS, &[])]), vec![20], "the groups");

        // A group goes on with who is left, and goes with the last.
        expect(fork.delete(7), 0, "the first member deleted");
        heard(RTM_DELNEXTHOP, 7);
        let group = heard(RTM_NEWNEXTHOP, 20);
        let of = Some(members(&[(8, 3)]));
        expect(group.attr(8, NHA_GROUP), of, "the member left");
        expect(fork.way(host), Ok("left"), "the way of the member left");
        expect(fork.delete(8), 0, "the last member deleted");
        let went = [
            heard(RTM_DELNEXTHOP, 8),
            netlink::receive(&listener).remove(0),
        ];
        expect(went[1].kind, RTM_DELNEXTHOP, "the group went");
        expect(fork.way(host), Err(ENETUNREACH), "a route by nothing");
        expect(fork.listed(to).is_none(), true, "no route is left");
        expect(fork.ids(0, &[]), vec![], "no nexthop is left");
        expect(fork.delete(8), -ENOENT, "one that went");

        // What it leads to is dropped.
        let id = 9u32.to_ne_bytes();
        let hole = [(NHA_ID, &id[..]), (NHA_BLACKHOLE, &[])];
        let made = fork.here.ask(RTM_NEWNEXTHOP, CREATE, &body(family), &hole);
        expect(made, 0, "a black hole");
        expect(fork.route(to, 9), 0, "a route into it");
        expect(fork.way(host), Err(EINVAL), "the way into it");
        let kind = fork.listed(to).expect("the route").body[7];
        expect(kind, RTN_BLACKHOLE, "the type it shows");
    }
}

/// A packet by a route with a nexthop gets there, and back.
fn packets() {
    let fork = Fork::new();
    for (other, net) in fork.there.iter().zip([1, 2]) {
        other.address("lo", "10.9.0.1/32");
        other.address("lo", "fd09::1/128");
        other.route("default", &format!("10.{net}.0.1"));
        other.route("default6", &format!("fd0{net}::1"));
    }
    let wait = std::time::Duration::from_secs(5);
    let [left, right] = &fork.there;
    expect(fork.single(CREATE, 1, "left", "10.1.0.2"), 0, "a nexthop");
    expect(fork.single(CREATE, 2, "left", "fd01::2"), 0, "one of IPv6");
    expect(fork.route("10.9.0.0/16", 1), 0, "a route");
    expect(fork.route("fd09::/64", 2), 0, "a route of IPv6");
    expect(
        fork.here.reaches(left, "10.9.0.1", wait),
        true,
        "the left one",
    );
    expect(fork.here.reaches(left, "fd09::1", wait), true, "it by IPv6");
    let replace = NLM_F_REPLACE;
    expect(
        fork.single(replace, 1, "right", "10.2.0.2"),
        0,
        "another way",
    );
    expect(fork.single(replace, 2, "right", "fd02::2"), 0, "of both");
    expect(
        fork.here.reaches(right, "10.9.0.1", wait),
        true,
        "the right one",
    );
    expect(
        fork.here.reaches(right, "fd09::1", wait),
        true,
        "it by IPv6",
    );

    // An IPv4 route by a gateway of IPv6, but not the other way around.
    expect(fork.route("10.8.0.0/16", 2), 0, "IPv4 by IPv6");
    expect(fork.way("10.8.0.1"), Ok("right"), "its way");
    let via = fork.listed("10.8.0.0/16").and_then(|r| r.attr(12, RTA_VIA));
    expect(via.is_some(), true, "a gateway of another family");
    expect(fork.route("fd08::/64", 1), -EINVAL, "IPv6 by IPv4");
}

/// The nexthops of a link go when it does, and when its carrier does.
fn links() {
    for carrier in [false, true] {
        let fork = Fork::new();
        expect(fork.single(CREATE, 1, "left", "10.1.0.2"), 0, "a nexthop");
        expect(fork.single(CREATE, 2, "right", "10.2.0.2"), 0, "another");
        expect(fork.group(CREATE, 3, &[(1, 1), (2, 1)]), 0, "both");
        expect(fork.route("10.8.0.0/16", 1), 0, "a route by one");
        expect(fork.route("10.9.0.0/16", 3), 0, "a route by both");
        if carrier {
            fork.there[0].lower("up");
        } else {
            fork.here.lower("left");
        }
        eventually("the nexthop to go", || fork.ids(0, &[]) == [2, 3]);
        expect(fork.listed("10.8.0.0/16").is_none(), true, "its route");
        expect(fork.way("10.9.0.1"), Ok("right"), "the way that is left");
        let via = if carrier { "carrier" } else { "link" };
        let again = fork.single(CREATE, 1, "left", "10.1.0.2");
        expect(again, -ENETDOWN, via);
    }
}

/// Without an address of IPv4 a link has no routes of it but those by a
/// nexthop.
fn addresses() {
    let fork = Fork::new();
    expect(fork.single(CREATE, 1, "left", "10.1.0.2"), 0, "a nexthop");
    expect(fork.route("10.8.0.0/16", 1), 0, "a route by it");
    fork.here.route("10.7.0.0/16", "10.1.0.2");
    let gone = ifaddrmsg(AF_INET as u8, 24, 0, fork.here.index("left"));
    let address = [(IFA_LOCAL, &[10, 1, 0, 1][..])];
    let gone = fork.here.ask(RTM_DELADDR, 0, &gone, &address);
    expect(gone, 0, "the end of the address");
    let own = fork.listed("10.7.0.0/16").is_some();
    expect(own, false, "the route with a hop of its own");
    expect(fork.ids(0, &[]), vec![1], "the nexthop");
    expect(fork.way("10.8.0.1"), Ok("left"), "the way by it");
}

/// A thousand routes by a group of as many hops as a route may have on both
/// kernels share the hops, and each lists all of them.
fn large() {
    const HOPS: u32 = 1024;
    const ROUTES: u32 = 1000;
    /// A copy of the hops for each route would take more than twice that.
    const MOST_KIB: u64 = 12 << 10;
    let fork = Fork::new();
    for id in 1..=HOPS {
        let (link, via) = [("left", "10.1.0.2"), ("right", "10.2.0.2")][id as usize % 2];
        expect(fork.single(CREATE, id, link, via), 0, "a nexthop");
    }
    let of: Vec<_> = (1..=HOPS).map(|id| (id, 1)).collect();
    expect(fork.group(CREATE, 5000, &of), 0, "a large group");

    let to = |n: u32| format!("10.{}.{}.0/24", 100 + n / 250, n % 250);
    expect(fork.route(&to(0), 5000), 0, "a route by it");
    let route = fork.listed(&to(0)).expect("the route");
    let hops = route.attr(12, RTA_MULTIPATH).expect("several hops");
    // A `struct rtnexthop` and a gateway each.
    expect(hops.len(), HOPS as usize * 16, "the hops of a route");
    let gateway = |hop: &[u8]| hop[12..].to_vec();
    let ends = [&hops[..16], &hops[hops.len() - 16..]].map(gateway);
    expect(ends, [vec![10, 2, 0, 2], vec![10, 1, 0, 2]], "both ends");

    let before = available();
    for n in 1..=ROUTES {
        expect(fork.route(&to(n), 5000), 0, "another one");
    }
    let taken = before.saturating_sub(available());
    if taken > MOST_KIB {
        fail(format!("{ROUTES} routes by one group took {taken} KiB"));
    }

    fork.here.lower("left");
    eventually("half the nexthops to go", || {
        fork.ids(0, &[]).len() == HOPS as usize / 2 + 1
    });
    expect(fork.way("10.100.7.1"), Ok("right"), "the way that is left");
}

/// What cannot be, with the reason.
fn refusals() {
    let fork = Fork::new();
    let here = &fork.here;
    here.explain();
    expect(fork.single(CREATE, 1, "left", "10.1.0.2"), 0, "a nexthop");
    expect(fork.single(CREATE, 2, "right", "10.2.0.2"), 0, "another");
    expect(fork.group(CREATE, 3, &[(1, 1), (2, 1)]), 0, "both");
    let hole = [(NHA_ID, &4u32.to_ne_bytes()[..]), (NHA_BLACKHOLE, &[])];
    let made = here.ask(RTM_NEWNEXTHOP, CREATE, &body(AF_INET), &hole);
    expect(made, 0, "a black hole");
    expect(fork.route("10.9.0.0/16", 1), 0, "a route");

    let left = here.index("left").to_ne_bytes();
    let far = 9999u32.to_ne_bytes();
    let via = [10, 1, 0, 2];
    let id = |id: u32| id.to_ne_bytes().to_vec();
    let v4 = body(AF_INET);
    let onlink = [v4[0], 0, 0, 0, RTNH_F_ONLINK, 0, 0, 0];
    let scoped = [v4[0], 253, 0, 0, 0, 0, 0, 0];
    let flagged = [v4[0], 0, 0, 0, 1, 0, 0, 0];
    let twice = members(&[(1, 1), (1, 1)]);
    let mut heavy = members(&[(1, 1)]);
    heavy[4..6].fill(255);
    let group = |of: &[(u32, u8)]| vec![(NHA_GROUP, members(of))];
    let (oif, to) = ((NHA_OIF, left.to_vec()), (NHA_GATEWAY, via.to_vec()));
    let new = CREATE;
    let change = NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    type Asked = (u16, [u8; 8], Vec<(u16, Vec<u8>)>, i32, &'static str);
    let asked: Vec<Asked> = vec![
        (
            new,
            scoped,
            vec![oif.clone()],
            EINVAL,
            "Invalid values in ancillary header",
        ),
        (
            new,
            flagged,
            vec![oif.clone()],
            EINVAL,
            "Invalid nexthop flags in ancillary header",
        ),
        (
            new,
            body(0),
            vec![oif.clone()],
            EINVAL,
            "Invalid address family",
        ),
        (
            new,
            v4,
            vec![to.clone()],
            EINVAL,
            "Device attribute required for non-blackhole and non-fdb nexthops",
        ),
        (
            new,
            v4,
            vec![(NHA_OIF, far.to_vec())],
            EINVAL,
            "Invalid device index",
        ),
        (
            new,
            v4,
            vec![oif.clone(), (NHA_GATEWAY, vec![0; 16])],
            EINVAL,
            "Invalid gateway",
        ),
        (
            new,
            onlink,
            vec![oif.clone()],
            EINVAL,
            "ONLINK flag can not be set for nexthop without a gateway",
        ),
        (
            new,
            v4,
            vec![oif.clone(), (NHA_BLACKHOLE, vec![])],
            EINVAL,
            "Blackhole attribute can not be used with gateway, oif, encap or fdb",
        ),
        (
            new,
            v4,
            vec![oif.clone(), (NHA_GATEWAY, vec![10, 77, 0, 1])],
            ENETUNREACH,
            "Nexthop has invalid gateway",
        ),
        (
            change,
            v4,
            vec![oif.clone()],
            EINVAL,
            "Replace requires nexthop id",
        ),
        (
            new,
            v4,
            group(&[(1, 1)]),
            EINVAL,
            "Invalid family for group",
        ),
        (
            new,
            body(0),
            vec![(NHA_GROUP, vec![1; 7])],
            EINVAL,
            "Invalid length for nexthop group attribute",
        ),
        (
            new,
            body(0),
            vec![(NHA_GROUP, twice)],
            EINVAL,
            "Nexthop id can not be used twice in a group",
        ),
        (
            new,
            body(0),
            vec![(NHA_GROUP, heavy)],
            EINVAL,
            "Invalid value for weight",
        ),
        (
            new,
            body(0),
            group(&[(99, 1)]),
            EINVAL,
            "Invalid nexthop id",
        ),
        (
            new,
            body(0),
            group(&[(3, 1)]),
            EINVAL,
            "Hash-threshold group can not be a nexthop within a group",
        ),
        (
            new,
            body(0),
            group(&[(1, 1), (4, 1)]),
            EINVAL,
            "Blackhole nexthop can not be used in a group with more than 1 path",
        ),
        (
            new,
            body(0),
            [group(&[(1, 1)]), vec![oif.clone()]].concat(),
            EINVAL,
            "No other attributes can be set in nexthop groups",
        ),
        (
            change,
            body(0),
            [group(&[(2, 1)]), vec![(NHA_ID, id(1))]].concat(),
            EINVAL,
            "Can not replace a nexthop with a nexthop group.",
        ),
        (
            change,
            v4,
            vec![oif.clone(), (NHA_ID, id(3))],
            EINVAL,
            "Can not replace a nexthop group with a nexthop.",
        ),
        (
            change,
            v4,
            vec![(NHA_BLACKHOLE, vec![]), (NHA_ID, id(2))],
            EINVAL,
            "Blackhole nexthop can not be a member of a group with more than one path",
        ),
        (
            NLM_F_ACK | NLM_F_REPLACE,
            v4,
            vec![oif.clone(), to, (NHA_ID, id(50))],
            ENOENT,
            "Replace specified without create and no entry exists",
        ),
    ];
    let mut wrong = Vec::new();
    let mut compare = |kind, flags, body: &[u8], attributes: &[(u16, &[u8])], want: (i32, &str)| {
        let (errno, text) = here.refusal(kind, flags, body, attributes);
        if (errno, text.as_str()) != want {
            wrong.push(format!("{want:?}, not {:?}", (errno, text)));
        }
    };
    for (flags, body, attributes, errno, why) in &asked {
        let attributes: Vec<_> = attributes.iter().map(|(k, v)| (*k, &v[..])).collect();
        compare(RTM_NEWNEXTHOP, *flags, body, &attributes, (*errno, why));
    }
    let mut to = rtmsg(AF_INET as u8, 16);
    to[6] = 0;
    let there = (RTA_DST, &[10, 7, 0, 0][..]);
    let none = [there, (RTA_NH_ID, &far)];
    let why = "Nexthop id does not exist";
    compare(RTM_NEWROUTE, CREATE, &to, &none, (EINVAL, why));
    let first = 1u32.to_ne_bytes();
    let both = [there, (RTA_NH_ID, &first), (RTA_OIF, &left)];
    let why = "Nexthop specification and nexthop id are mutually exclusive";
    compare(RTM_NEWROUTE, CREATE, &to, &both, (EINVAL, why));
    expect(wrong.join("\n"), String::new(), "the refusals");

    // One without an id is given one that is free.
    let attributes = [(NHA_OIF, &left[..])];
    let made = here.ask(RTM_NEWNEXTHOP, CREATE, &v4, &attributes);
    expect(made, 0, "a nexthop without an id");
    let ids = fork.ids(0, &[]);
    expect((ids.len(), ids.contains(&0)), (5, false), "the ids");
}

fn main() {
    routes();
    packets();
    links();
    addresses();
    large();
    refusals();
}
