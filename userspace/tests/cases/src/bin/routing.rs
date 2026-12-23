//! What decides where a packet goes: the rules and the tables they name,
//! the kinds of routes and what may be added beside what, several hops and
//! their weights, metrics, the marks and the packet information of sockets,
//! neighbors set by hand and answered for.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use cases::identity::{become_user, expect};
use cases::namespaces::must;
use cases::net::{
    self, get_int, set_int, set_opt, AF_INET, AF_INET6, IPPROTO_IP, IPPROTO_IPV6, SOL_SOCKET,
};
use cases::netlink;
use cases::netlink::*;
use cases::networks::*;
use cases::raw::{EACCES, EADDRNOTAVAIL, EEXIST, EINVAL, ENOENT, EPERM};

const EHOSTUNREACH: i32 = 113;
const ENETUNREACH: i32 = 101;

const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_APPEND: u16 = 0x800;

const RTA_SRC: u16 = 2;
const RTA_IIF: u16 = 3;
const RTA_METRICS: u16 = 8;
const RTA_MULTIPATH: u16 = 9;
const RTA_MARK: u16 = 16;
const RTA_VIA: u16 = 18;
const RTA_UID: u16 = 25;
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;
const RTAX_MTU: u16 = 2;
const RTAX_HOPLIMIT: u16 = 10;
const RTNH_F_ONLINK: u32 = 4;

const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_FLOW: u16 = 11;
const FRA_SUPPRESS_IFGROUP: u16 = 13;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const FRA_UID_RANGE: u16 = 20;
const FRA_IP_PROTO: u16 = 22;
const FRA_DPORT_RANGE: u16 = 24;
const TO_TABLE: u8 = 1;
const GOTO: u8 = 2;
const FIB_RULE_INVERT: u32 = 2;

const RTN_BLACKHOLE: u8 = 6;
const RTN_UNREACHABLE: u8 = 7;
const RTN_PROHIBIT: u8 = 8;
const RTN_THROW: u8 = 9;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NUD_PERMANENT: u16 = 0x80;
const NTF_PROXY: u8 = 8;

const SO_BINDTODEVICE: i32 = 25;
const SO_MARK: i32 = 36;
const IP_PKTINFO: i32 = 8;
const IP_FREEBIND: i32 = 15;
const IP_MTU: i32 = 14;
const IP_TRANSPARENT: i32 = 19;
const IPV6_RECVPKTINFO: i32 = 49;
const IPV6_PKTINFO: i32 = 50;

const PORT: u16 = 7100;
/// A table nothing else uses.
const TABLE: u32 = 1000;

/// A machine with a link to each of two others, which both have the
/// addresses everybody asks for.
struct Fork {
    here: Machine,
    left: Machine,
    right: Machine,
}

impl Fork {
    fn new() -> Fork {
        let [here, left, right] = [Machine::new(), Machine::new(), Machine::new()];
        here.join("left", &left, "up");
        here.join("right", &right, "up");
        for (name, there, net) in [("left", &left, 1), ("right", &right, 2)] {
            here.address(name, &format!("10.{net}.0.1/24"));
            here.address(name, &format!("fd0{net}::1/64"));
            there.address("up", &format!("10.{net}.0.2/24"));
            there.address("up", &format!("fd0{net}::2/64"));
            there.address("lo", "10.9.0.1/32");
            there.address("lo", "fd09::1/128");
            there.route("default", &format!("10.{net}.0.1"));
            there.route("default6", &format!("fd0{net}::1"));
        }
        Fork { here, left, right }
    }

    /// The main table leads right, another one left.
    fn parted() -> Fork {
        let fork = Fork::new();
        for (to, right, left) in [
            ("10.9.0.0/16", "10.2.0.2", "10.1.0.2"),
            ("fd09::/16", "fd02::2", "fd01::2"),
        ] {
            fork.here.route(to, right);
            let table = TABLE.to_ne_bytes();
            let added = fork
                .here
                .try_route(RTN_UNICAST, to, left, &[(RTA_TABLE, &table)]);
            expect(added, 0, "a route in another table");
        }
        fork
    }
}

/// Where a packet of `flow` to `to` goes: the name of the interface or the
/// error.
fn way(machine: &Machine, to: &str, flow: &[(u16, &[u8])]) -> Result<String, i32> {
    let (family, bytes) = octets(to.parse().unwrap());
    let mut body = rtmsg(family, bytes.len() as u8 * 8);
    body[4..].fill(0);
    let mut request = Request::new(RTM_GETROUTE, 0, 7, &body).attr(RTA_DST, &bytes);
    request = with(request, flow);
    request.send(&machine.netlink);
    let answers = receive(&machine.netlink);
    let answer = &answers[0];
    if answer.kind == NLMSG_ERROR {
        return Err(-answer.error().0);
    }
    let oif = answer.attr(12, RTA_OIF).expect("an interface");
    let oif = i32::from_ne_bytes(oif.try_into().unwrap());
    let names = ["left", "right", "lo"];
    let name = names.iter().find(|name| machine.index(name) == oif);
    Ok(name.map_or(oif.to_string(), |name| name.to_string()))
}

fn leads(machine: &Machine, to: &str, flow: &[(u16, &[u8])], want: &str) {
    let got = way(machine, to, flow);
    expect(
        got,
        Ok(want.into()),
        &format!("the way of {flow:?} to {to}"),
    );
}

/// Asks for a rule of `action` or for its end.
fn rule(
    machine: &Machine,
    kind: u16,
    v6: bool,
    (source, destination): (u8, u8),
    (action, flags): (u8, u32),
    attributes: &[(u16, &[u8])],
) -> i32 {
    let family = if v6 { AF_INET6 } else { AF_INET };
    let mut body = [0; 12];
    body[0] = family as u8;
    body[1] = destination;
    body[2] = source;
    body[7] = action;
    body[8..].copy_from_slice(&flags.to_ne_bytes());
    let flags = if kind == RTM_NEWRULE { CREATE } else { 0 };
    machine.ask(kind, flags, &body, attributes)
}

/// The priorities of the rules of one family.
fn priorities(machine: &Machine, family: i32) -> Vec<u32> {
    let mut body = [0; 12];
    body[0] = family as u8;
    let request = Request::new(RTM_GETRULE, NLM_F_DUMP, 5, &body);
    dump(&machine.netlink, request, RTM_NEWRULE, 5)
        .iter()
        .map(|rule| {
            rule.attr(12, FRA_PRIORITY)
                .map_or(0, |bytes| u32::from_ne_bytes(bytes.try_into().unwrap()))
        })
        .collect()
}

/// A gateway may be an address of this machine, also for a second route to
/// a subnet that holds it: the first one, which has a gateway of its own, is
/// no way to it.
fn own_gateway() {
    let machine = Machine::new();
    expect(machine.add("dummy", "own", &[], &[]), 0, "a dummy");
    machine.raise("own");
    machine.address("own", "10.7.0.2/32");
    let oif = machine.index("own").to_ne_bytes();
    for table in [u32::from(RT_TABLE_MAIN), TABLE, TABLE + 1] {
        let more = [(RTA_OIF, &oif[..]), (RTA_TABLE, &table.to_ne_bytes())];
        let added = machine.try_route(RTN_UNICAST, "10.7.0.0/24", "10.7.0.2", &more);
        expect(
            added,
            0,
            &format!("a route by an own address in table {table}"),
        );
    }
    let added = machine.try_route(RTN_UNICAST, "10.8.0.0/24", "10.7.0.9", &[]);
    expect(added, -ENETUNREACH, "a gateway behind a gateway");
}

/// Each thing a rule can select by, with a packet it takes and one it
/// leaves.
fn rules() {
    let fork = Fork::parted();
    let here = &fork.here;
    expect(priorities(here, AF_INET), vec![0, 32766, 32767], "rules");
    expect(priorities(here, AF_INET6), vec![0, 32766], "rules of IPv6");
    here.set("ipv4/ip_forward", 1);
    here.set("ipv6/conf/all/forwarding", 1);

    let table = TABLE.to_ne_bytes();
    let number = |value: u32| value.to_ne_bytes();
    let left = number(here.index("left") as u32);
    let right = number(here.index("right") as u32);
    let uids = [number(1000), number(1999)].concat();
    let ports = [80u16.to_ne_bytes(), 90u16.to_ne_bytes()].concat();
    let udp = [17u8];
    let tcp = [6u8];
    type Attributes<'a> = Vec<(u16, &'a [u8])>;
    /// What a rule chooses by, the lengths of its prefixes, its selector,
    /// and a request it takes and one it does not.
    type Case<'a> = (
        &'a str,
        (u8, u8),
        Attributes<'a>,
        Attributes<'a>,
        Attributes<'a>,
    );
    for v6 in [false, true] {
        let (to, source, net) = match v6 {
            false => ("10.9.0.1", "10.1.0.1", 8),
            true => ("fd09::1", "fd01::1", 16),
        };
        let from_net = octets(if v6 { "fd01::" } else { "10.0.0.0" }.parse().unwrap()).1;
        let to_net = octets(to.parse().unwrap()).1;
        let source = octets(source.parse().unwrap()).1;
        let none = || vec![];
        let cases: Vec<Case> = vec![
            (
                "a mark",
                (0, 0),
                vec![(FRA_FWMARK, b"\x02\0\0\0"), (FRA_FWMASK, b"\x0f\0\0\0")],
                vec![(RTA_MARK, b"\x12\0\0\0")],
                vec![(RTA_MARK, b"\x13\0\0\0")],
            ),
            (
                "a source",
                (net, 0),
                vec![(FRA_SRC, &from_net)],
                vec![(RTA_SRC, &source)],
                none(),
            ),
            (
                "a user",
                (0, 0),
                vec![(FRA_UID_RANGE, &uids)],
                vec![(RTA_UID, b"\xe8\x03\0\0")],
                vec![(RTA_UID, b"\0\0\0\0")],
            ),
            (
                "a protocol",
                (0, 0),
                vec![(FRA_IP_PROTO, &tcp)],
                vec![(RTA_IP_PROTO, &tcp)],
                vec![(RTA_IP_PROTO, &udp)],
            ),
            (
                "a range of ports",
                (0, 0),
                vec![(FRA_IP_PROTO, &tcp), (FRA_DPORT_RANGE, &ports)],
                vec![(RTA_IP_PROTO, &tcp), (RTA_DPORT, b"\0\x55")],
                vec![
                    (RTA_IP_PROTO, &tcp),
                    (RTA_DPORT, b"\0\x5b"),
                    (RTA_SPORT, b"\0\x55"),
                ],
            ),
            (
                "an interface to leave by",
                (0, 0),
                vec![(FRA_OIFNAME, b"left\0")],
                vec![(RTA_OIF, &left)],
                vec![(RTA_OIF, &right)],
            ),
            (
                "an interface it came by",
                (0, 0),
                vec![(FRA_IIFNAME, b"left\0")],
                vec![(RTA_IIF, &left), (RTA_SRC, &to_net)],
                none(),
            ),
        ];
        for (what, lengths, selector, taken, missed) in cases {
            let mut attributes = selector.clone();
            attributes.push((FRA_TABLE, &table));
            let act = (TO_TABLE, 0);
            let code = rule(here, RTM_NEWRULE, v6, lengths, act, &attributes);
            expect(code, 0, what);
            if what == "an interface it came by" {
                // From where the packet comes matters to the filter of
                // sources: let it be one the left side has.
                let from = if v6 { "fd01::7" } else { "10.1.0.7" };
                let from = octets(from.parse().unwrap()).1;
                leads(here, to, &[(RTA_IIF, &left), (RTA_SRC, &from)], "left");
            } else {
                leads(here, to, &taken, "left");
            }
            leads(here, to, &missed, "right");
            let code = rule(here, RTM_DELRULE, v6, lengths, act, &attributes);
            expect(code, 0, "a rule deleted");
            let code = rule(here, RTM_DELRULE, v6, lengths, act, &attributes);
            expect(code, -ENOENT, "a rule deleted twice");
        }
        // A destination, and everything but one.
        let one = if v6 { 128 } else { 32 };
        let attributes = [(FRA_DST, &to_net[..]), (FRA_TABLE, &table)];
        for (flags, want) in [(0, "left"), (FIB_RULE_INVERT, "right")] {
            let act = (TO_TABLE, flags);
            let code = rule(here, RTM_NEWRULE, v6, (0, one), act, &attributes);
            expect(code, 0, "a rule of a destination");
            leads(here, to, &[], want);
            let code = rule(here, RTM_DELRULE, v6, (0, one), act, &attributes);
            expect(code, 0, "a rule deleted");
        }
    }
}

/// What a rule can do besides naming a table.
fn actions() {
    let fork = Fork::parted();
    let here = &fork.here;
    let to = "10.9.0.1";
    let table = TABLE.to_ne_bytes();
    let pref = |value: u32| value.to_ne_bytes();
    let add = |act: u8, attributes: &[(u16, &[u8])]| {
        rule(here, RTM_NEWRULE, false, (0, 0), (act, 0), attributes)
    };
    let delete = |priority: u32| {
        let attributes = [(FRA_PRIORITY, &pref(priority)[..])];
        let code = rule(here, RTM_DELRULE, false, (0, 0), (0, 0), &attributes);
        expect(code, 0, "a rule deleted by its priority");
    };
    for (act, want) in [
        (RTN_BLACKHOLE, EINVAL),
        (RTN_UNREACHABLE, ENETUNREACH),
        (RTN_PROHIBIT, EACCES),
    ] {
        expect(add(act, &[(FRA_PRIORITY, &pref(50))]), 0, "a refusal");
        expect(way(here, to, &[]), Err(want), "a refused packet");
        delete(50);
    }
    // Past a rule that refuses to the one that leads left.
    let goto = [(FRA_PRIORITY, &pref(50)[..]), (FRA_GOTO, &pref(70))];
    expect(add(GOTO, &goto), 0, "a rule that leads nowhere yet");
    expect(add(RTN_BLACKHOLE, &[(FRA_PRIORITY, &pref(60))]), 0, "60");
    expect(way(here, to, &[]), Err(EINVAL), "a way past no target");
    let target = [(FRA_PRIORITY, &pref(70)[..]), (FRA_TABLE, &table)];
    expect(add(TO_TABLE, &target), 0, "a target");
    leads(here, to, &[], "left");
    expect(add(TO_TABLE, &target), -EEXIST, "the same rule again");
    // Neither realms nor a group, said outright, as netlink libraries do.
    let nothing = [
        (FRA_PRIORITY, &pref(65)[..]),
        (FRA_TABLE, &table),
        (FRA_FLOW, &pref(0)),
        (FRA_SUPPRESS_IFGROUP, &pref(u32::MAX)),
    ];
    expect(add(TO_TABLE, &nothing), 0, "a rule without realms");
    delete(65);
    let back = [(FRA_PRIORITY, &pref(90)[..]), (FRA_GOTO, &pref(80))];
    expect(add(GOTO, &back), -EINVAL, "a way back");
    delete(70);
    delete(60);
    delete(50);

    // A table whose short prefixes do not count, as a VPN has it.
    let suppress = [
        (FRA_PRIORITY, &pref(50)[..]),
        (FRA_TABLE, &table),
        (FRA_SUPPRESS_PREFIXLEN, &pref(16)),
    ];
    expect(add(TO_TABLE, &suppress), 0, "a rule that suppresses");
    leads(here, to, &[], "right");
    let longer = [(RTA_TABLE, &table[..])];
    let code = here.try_route(RTN_UNICAST, "10.9.0.0/24", "10.1.0.2", &longer);
    expect(code, 0, "a longer route");
    leads(here, to, &[], "left");
    // A route of the table that gives the packet back to the rules.
    let code = here.try_route(RTN_THROW, "10.9.0.1/32", "", &longer);
    expect(code, 0, "a throw route");
    leads(here, to, &[], "right");
}

/// The kinds of routes, and what may be added beside what.
fn routes() {
    let fork = Fork::new();
    let here = &fork.here;
    for (kind, errors) in [
        (RTN_BLACKHOLE, (EINVAL, EINVAL)),
        (RTN_UNREACHABLE, (EHOSTUNREACH, EHOSTUNREACH)),
        (RTN_PROHIBIT, (EACCES, EACCES)),
    ] {
        expect(here.try_route(kind, "10.9.0.0/16", "", &[]), 0, "refusal");
        expect(here.try_route(kind, "fd09::/16", "", &[]), 0, "refusal");
        expect(way(here, "10.9.0.1", &[]), Err(errors.0), "a refusal");
        expect(way(here, "fd09::1", &[]), Err(errors.1), "a refusal");
        expect(here.forget("10.9.0.0/16"), 0, "a route deleted");
        expect(here.forget("fd09::/16"), 0, "a route deleted");
    }
    expect(way(here, "10.9.0.1", &[]), Err(ENETUNREACH), "no route");
    let stranger = [(RTA_SRC, &[10, 66, 0, 1][..])];
    let got = way(here, "10.1.0.2", &stranger);
    expect(got, Err(ENETUNREACH), "a source of another machine");

    let body = |length: u8| {
        let mut body = rtmsg(AF_INET as u8, length);
        body[6] = 0;
        body
    };
    let to = [10, 9, 0, 0];
    let add = |flags: u16, via: [u8; 4], priority: u32| {
        let priority = priority.to_ne_bytes();
        let attributes = [
            (RTA_DST, &to[..]),
            (RTA_GATEWAY, &via),
            (RTA_PRIORITY, &priority),
        ];
        here.ask(RTM_NEWROUTE, flags, &body(16), &attributes)
    };
    let (left, right) = ([10, 1, 0, 2], [10, 2, 0, 2]);
    expect(add(NLM_F_REPLACE, left, 0), -ENOENT, "nothing to replace");
    expect(add(NLM_F_CREATE | NLM_F_EXCL, left, 0), 0, "a route");
    expect(
        add(NLM_F_CREATE | NLM_F_EXCL, right, 0),
        -EEXIST,
        "another exclusively",
    );
    expect(add(NLM_F_CREATE | NLM_F_REPLACE, right, 0), 0, "another");
    leads(here, "10.9.0.1", &[], "right");
    expect(add(NLM_F_CREATE | NLM_F_APPEND, left, 0), 0, "one after it");
    leads(here, "10.9.0.1", &[], "right");
    // Without any of the flags, one goes before those there are.
    expect(add(NLM_F_CREATE, left, 10), 0, "one of a worse metric");
    leads(here, "10.9.0.1", &[], "right");
    expect(here.forget("10.9.0.0/16"), 0, "the first route deleted");
    leads(here, "10.9.0.1", &[], "left");
    expect(here.forget("10.9.0.0/16"), 0, "the second");
    expect(here.forget("10.9.0.0/16"), 0, "the third");
    expect(here.forget("10.9.0.0/16"), -3, "none left");

    // A gateway nobody can reach, until it is said to be on the link.
    let far = [10, 77, 0, 1];
    let oif = here.index("left").to_ne_bytes();
    let attributes = [(RTA_DST, &to[..]), (RTA_GATEWAY, &far), (RTA_OIF, &oif)];
    let code = here.ask(RTM_NEWROUTE, CREATE, &body(16), &attributes);
    expect(code, -ENETUNREACH, "a gateway on no link");
    let mut onlink = body(16);
    onlink[8..].copy_from_slice(&RTNH_F_ONLINK.to_ne_bytes());
    let code = here.ask(RTM_NEWROUTE, CREATE, &onlink, &attributes);
    expect(code, 0, "a gateway said to be on a link");
    leads(here, "10.9.0.1", &[], "left");
    expect(here.forget("10.9.0.0/16"), 0, "a route deleted");

    // An IPv4 route by an IPv6 gateway.
    let gateway = octets("fd01::2".parse().unwrap()).1;
    let via = [&(AF_INET6 as u16).to_ne_bytes()[..], &gateway].concat();
    let attributes = [(RTA_DST, &to[..]), (RTA_VIA, &via), (RTA_OIF, &oif)];
    let code = here.ask(RTM_NEWROUTE, CREATE, &body(16), &attributes);
    expect(code, 0, "a gateway of the other family");
    fork.left.set("ipv4/conf/up/rp_filter", 0);
    expect(answers(&fork, "10.9.0.1", |_| {}), Some("left"), "by IPv6");
}

/// A gateway is where the table of its route says, before the rules do.
fn gateways() {
    let fork = Fork::new();
    let here = &fork.here;
    let table = TABLE.to_ne_bytes();
    let left = here.index("left").to_ne_bytes();
    let try_table = |to: &str, via: &str, more: &[(u16, &[u8])]| {
        let attributes = [&[(RTA_TABLE, &table[..])], more].concat();
        here.try_route(RTN_UNICAST, to, via, &attributes)
    };
    for (net, gateway, to, near) in [
        ("10.7.0.0/24", "10.7.0.1", "10.9.0.0/16", "10.2.0.2"),
        ("fd07::/64", "fd07::1", "fd09::/16", "fd02::2"),
    ] {
        let unreachable = match gateway.contains(':') {
            true => -EHOSTUNREACH,
            false => -ENETUNREACH,
        };
        expect(try_table(to, gateway, &[]), unreachable, "a far gateway");
        let (address, length) = prefix(net);
        let (family, bytes) = octets(address);
        let mut body = rtmsg(family, length);
        body[6] = RT_SCOPE_LINK;
        let direct = [(RTA_TABLE, &table[..]), (RTA_DST, &bytes), (RTA_OIF, &left)];
        let code = here.ask(RTM_NEWROUTE, CREATE, &body, &direct);
        expect(code, 0, "a network in another table");
        expect(try_table(to, gateway, &[]), 0, "a gateway in it");
        let code = here.try_route(RTN_UNICAST, to, gateway, &[]);
        expect(code, unreachable, "the gateway for the main table");
        // One that the table knows a longer way to is on a link still.
        let everything = if family == AF_INET as u8 {
            "default"
        } else {
            "default6"
        };
        expect(try_table(everything, gateway, &[]), 0, "a default route");
        let more = [(RTA_PRIORITY, &5u32.to_ne_bytes()[..])];
        expect(try_table(to, near, &more), 0, "a gateway of the main table");
    }
}

/// What a request for an IPv4 route may not say, and what one that deletes a
/// route has to.
fn requests() {
    let fork = Fork::new();
    let here = &fork.here;
    let (left, right) = (here.index("left"), here.index("right"));
    let (oif, other) = (left.to_ne_bytes(), right.to_ne_bytes());
    let to = [10, 9, 0, 0];
    let ask = |kind: u16, scope: u8, flags: u32, more: &[(u16, &[u8])]| {
        let mut body = rtmsg(AF_INET as u8, 16);
        body[6] = scope;
        body[8..].copy_from_slice(&flags.to_ne_bytes());
        let flags = if kind == RTM_NEWROUTE { CREATE } else { 0 };
        let attributes = [&[(RTA_DST, &to[..])], more].concat();
        here.ask(kind, flags, &body, &attributes)
    };
    let add = |scope: u8, flags: u32, more: &[(u16, &[u8])]| ask(RTM_NEWROUTE, scope, flags, more);
    let link = RT_SCOPE_LINK;
    const RTNH_F_DEAD: u32 = 1;
    const RTNH_F_LINKDOWN: u32 = 16;
    for flag in [RTNH_F_ONLINK, RTNH_F_DEAD, RTNH_F_LINKDOWN] {
        let code = add(link, flag, &[(RTA_OIF, &oif)]);
        expect(code, -EINVAL, &format!("flag {flag} of a route"));
    }
    let list = [hop(left, 1, "10.1.0.2"), hop(right, 1, "10.2.0.2")].concat();
    let list = (RTA_MULTIPATH, &list[..]);
    let code = add(0, 0, &[list, (RTA_OIF, &other)]);
    expect(code, -EINVAL, "another interface than the first hop has");
    let code = add(0, 0, &[list, (RTA_GATEWAY, &[10, 2, 0, 2])]);
    expect(code, -EINVAL, "another gateway than the first hop has");
    expect(add(RT_SCOPE_HOST, 0, &[list]), -EINVAL, "hops of a host");
    let source = (RTA_PREFSRC, &to[..]);
    let code = add(link, 0, &[(RTA_OIF, &oif), source]);
    expect(code, -EINVAL, "the destination as the source");
    // What says that a gateway is on the link still names a neighbor.
    let on_link = |gateway: [u8; 4]| {
        let named = [(RTA_OIF, &oif[..]), (RTA_GATEWAY, &gateway)];
        add(0, RTNH_F_ONLINK, &named)
    };
    let delete = |more: &[(u16, &[u8])]| ask(RTM_DELROUTE, RT_SCOPE_NOWHERE, 0, more);
    for gateway in [
        [10, 1, 0, 1],
        [10, 1, 0, 255],
        [10, 2, 0, 1],
        [10, 2, 0, 255],
        [255; 4],
        [224, 0, 0, 5],
    ] {
        expect(on_link(gateway), -EINVAL, &format!("a gateway {gateway:?}"));
    }
    expect(on_link([10, 2, 0, 7]), 0, "a gateway like one elsewhere");
    expect(delete(&[]), 0, "a route deleted");

    let metric = |mtu: u32| nest(&[(RTAX_MTU, &mtu.to_ne_bytes())]);
    let (small, large) = (metric(1300), metric(1400));
    expect(add(0, 0, &[list, (RTA_METRICS, &small)]), 0, "two hops");
    const ESRCH: i32 = 3;
    let code = delete(&[(RTA_METRICS, &large)]);
    expect(code, -ESRCH, "a route of another MTU");
    let bare = |index: i32| [&8u16.to_ne_bytes()[..], &[0, 0], &index.to_ne_bytes()].concat();
    let turned = [bare(right), bare(left)].concat();
    let code = delete(&[(RTA_MULTIPATH, &turned)]);
    expect(code, -ESRCH, "hops in another order");
    let named = [bare(left), bare(right)].concat();
    let code = delete(&[(RTA_MULTIPATH, &named), (RTA_METRICS, &small)]);
    expect(code, 0, "hops by their interfaces");
}

/// What gateways and lists of hops IPv6 takes, and what it takes away.
fn hops_of_ipv6() {
    let fork = Fork::new();
    let here = &fork.here;
    let (left, right) = (here.index("left"), here.index("right"));
    let oif = left.to_ne_bytes();
    let to = "fd09::/16";
    let add = |via: &str, more: &[(u16, &[u8])]| here.try_route(RTN_UNICAST, to, via, more);

    // Every link has all link-local addresses, with a route to them or not.
    let link_local = octets("fe80::".parse().unwrap()).1;
    let mut body = rtmsg(AF_INET6 as u8, 64);
    body[4..].fill(0);
    let subnet = [(RTA_DST, &link_local[..]), (RTA_OIF, &oif)];
    let code = here.ask(RTM_DELROUTE, 0, &body, &subnet);
    expect(code, 0, "no route to link-local addresses");
    expect(add("fe80::9", &[]), -EINVAL, "one of no link");
    expect(add("fe80::9", &[(RTA_OIF, &oif)]), 0, "one of a link");
    expect(here.forget(to), 0, "a route deleted");
    // The machine has one of these on the other link.
    here.address("right", "fe80::77/64");
    expect(add("fe80::77", &[(RTA_OIF, &oif)]), 0, "one like its own");
    expect(here.forget(to), 0, "a route deleted");
    let other = right.to_ne_bytes();
    let code = add("fe80::77", &[(RTA_OIF, &other)]);
    expect(code, -EINVAL, "its own");

    let without = [&8u16.to_ne_bytes()[..], &[0, 0], &oif].concat();
    let list = [hop(right, 1, "fd02::2"), without.clone()].concat();
    let code = add("", &[(RTA_MULTIPATH, &list)]);
    expect(code, -EINVAL, "a hop without a gateway");
    let code = add("fd01::2", &[(RTA_MULTIPATH, &list)]);
    expect(code, 0, "a hop with the gateway of its route");
    expect(here.forget(to), 0, "a route deleted");

    // A list of hops deletes those, in whatever order it has them.
    let three = [
        hop(left, 1, "fd01::2"),
        hop(left, 1, "fd01::3"),
        hop(right, 1, "fd02::2"),
    ];
    expect(
        add("", &[(RTA_MULTIPATH, &three.concat())]),
        0,
        "three hops",
    );
    let bytes = octets("fd09::".parse().unwrap()).1;
    let delete = |hops: &[u8]| {
        let mut body = rtmsg(AF_INET6 as u8, 16);
        body[4..].fill(0);
        let attributes = [(RTA_DST, &bytes[..]), (RTA_MULTIPATH, hops)];
        here.ask(RTM_DELROUTE, 0, &body, &attributes)
    };
    let two = [three[1].clone(), three[0].clone()].concat();
    expect(delete(&two), 0, "two hops deleted");
    for n in 1..9 {
        leads(here, &format!("fd09::{n}"), &[], "right");
    }
    let gone = [three[0].clone(), three[2].clone()].concat();
    const ESRCH: i32 = 3;
    // The one that is there goes, and the other fails the request.
    expect(
        delete(&gone),
        -ESRCH,
        "the last hop beside one that is gone",
    );
    expect(way(here, "fd09::1", &[]), Err(ENETUNREACH), "no hop");
    expect(delete(&gone), -ESRCH, "no hops deleted");

    // A route by a gateway replaces one like it and not one of the link.
    let ask = |flags: u16, more: &[(u16, &[u8])]| {
        let mut body = rtmsg(AF_INET6 as u8, 16);
        body[6] = 0;
        let attributes = [&[(RTA_DST, &bytes[..])], more].concat();
        here.ask(RTM_NEWROUTE, NLM_F_CREATE | flags, &body, &attributes)
    };
    let gateway = |text: &str| octets(text.parse().unwrap()).1;
    let (old, new) = (gateway("fd02::2"), gateway("fd02::3"));
    expect(ask(0, &[(RTA_OIF, &oif)]), 0, "a network");
    expect(ask(NLM_F_APPEND, &[(RTA_GATEWAY, &old)]), 0, "a gateway");
    expect(ask(NLM_F_REPLACE, &[(RTA_GATEWAY, &new)]), 0, "another");
    expect(ask(NLM_F_EXCL, &[(RTA_GATEWAY, &new)]), -EEXIST, "it again");
    leads(here, "fd09::1", &[], "left");
    let network = [(RTA_DST, &bytes[..]), (RTA_OIF, &oif)];
    let mut body = rtmsg(AF_INET6 as u8, 16);
    body[4..].fill(0);
    let code = here.ask(RTM_DELROUTE, 0, &body, &network);
    expect(code, 0, "the network deleted");
    leads(here, "fd09::1", &[], "right");

    here.set("ipv6/conf/left/disable_ipv6", 1);
    let code = add("", &[(RTA_OIF, &oif)]);
    expect(code, -EACCES, "an interface without IPv6");
}

/// `struct rtnexthop` with its gateway.
fn hop(index: i32, weight: u8, via: &str) -> Vec<u8> {
    let (_, bytes) = octets(via.parse().unwrap());
    let gateway = nest(&[(RTA_GATEWAY, &bytes)]);
    let mut hop = (8 + gateway.len() as u16).to_ne_bytes().to_vec();
    hop.extend([0, weight - 1]);
    hop.extend(index.to_ne_bytes());
    hop.extend(gateway);
    hop
}

/// The attributes of the route to the network `to` in a table, if there is one.
fn found(machine: &Machine, to: &str, table: u32) -> Option<Message> {
    let (family, bytes) = octets(prefix(to).0);
    let mut body = route_dump();
    body[0] = family;
    let request = Request::new(RTM_GETROUTE, NLM_F_DUMP, 31, &body);
    let routes = dump(&machine.netlink, request, RTM_NEWROUTE, 31);
    routes.into_iter().find(|route| {
        route.attr(12, RTA_DST).as_deref() == Some(&bytes)
            && route.attr(12, RTA_TABLE).as_deref() == Some(&table.to_ne_bytes())
    })
}

/// What stays of routes when an address or an interface that they name goes.
fn losses() {
    let machine = Machine::new();
    let links = [("left", 1), ("right", 2)];
    for (name, net) in links {
        expect(machine.add("dummy", name, &[], &[]), 0, "an interface");
        machine.raise(name);
        machine.address(name, &format!("10.{net}.0.1/24"));
        machine.address(name, &format!("fd0{net}::1/64"));
    }
    let (left, right) = (machine.index("left"), machine.index("right"));
    let main = u32::from(RT_TABLE_MAIN);
    let is_there = |to: &str, table: u32, want: bool, what: &str| {
        expect(found(&machine, to, table).is_some(), want, what);
    };
    let forget = |name: &str, address: &str| {
        let (address, length) = prefix(address);
        let (family, bytes) = octets(address);
        let body = ifaddrmsg(family, length, 0, machine.index(name));
        let code = machine.ask(RTM_DELADDR, 0, &body, &[(IFA_LOCAL, &bytes)]);
        expect(code, 0, "an address deleted");
    };
    let (two, one, sent) = ("10.8.0.0/16", "10.9.0.0/16", "10.7.0.0/16");
    let hops = [hop(left, 1, "10.1.0.2"), hop(right, 1, "10.2.0.2")].concat();
    let source = octets("10.1.0.1".parse().unwrap()).1;
    let oif = right.to_ne_bytes();
    let add = |to: &str, via: &str, more: &[(u16, &[u8])]| {
        let code = machine.try_route(RTN_UNICAST, to, via, more);
        expect(code, 0, "a route");
    };
    add(two, "", &[(RTA_MULTIPATH, &hops)]);
    add(one, "10.1.0.2", &[]);
    for table in [main, TABLE] {
        let table = table.to_ne_bytes();
        let more = [
            (RTA_TABLE, &table[..]),
            (RTA_OIF, &oif),
            (RTA_PREFSRC, &source),
        ];
        add(sent, "", &more);
    }

    // The interface takes no part in IPv4 without an address.
    forget("left", "10.1.0.1/24");
    is_there(two, main, true, "a route with a hop elsewhere");
    is_there(one, main, false, "a route without another hop");
    is_there(sent, main, false, "a route from no address");
    is_there(sent, TABLE, true, "one that another table has");
    for n in 1..9 {
        leads(&machine, &format!("10.8.0.{n}"), &[], "right");
    }

    expect(machine.forget(two), 0, "a route deleted");
    machine.address("left", "10.1.0.1/24");
    add(two, "", &[(RTA_MULTIPATH, &hops)]);
    let vias = ["fd01::2", "fd02::2"];
    let hops = [hop(left, 1, vias[0]), hop(right, 1, vias[1])].concat();
    add("fd08::/16", "", &[(RTA_MULTIPATH, &hops)]);
    expect(machine.remove("left"), 0, "an interface deleted");
    is_there(two, main, false, "an IPv4 route with a hop to nowhere");
    is_there(
        "fd08::/16",
        main,
        true,
        "an IPv6 route with a hop elsewhere",
    );

    machine.address("right", "fd02::5/64");
    let source = octets("fd02::5".parse().unwrap()).1;
    add("fd07::/16", "", &[(RTA_OIF, &oif), (RTA_PREFSRC, &source)]);
    let preferred = || {
        let route = found(&machine, "fd07::/16", main);
        route.expect("an IPv6 route").attr(12, RTA_PREFSRC)
    };
    expect(preferred(), Some(source), "a source");
    forget("right", "fd02::5/64");
    expect(preferred(), None, "a source that is gone");
}

/// Several hops of one route, chosen by what a packet says of its flow.
fn hops() {
    let fork = Fork::new();
    let here = &fork.here;
    let (left, right) = (here.index("left"), here.index("right"));
    for (v6, to, vias) in [
        (false, "10.9.0.0/16", ["10.1.0.2", "10.2.0.2"]),
        (true, "fd09::/16", ["fd01::2", "fd02::2"]),
    ] {
        let hops = [hop(left, 3, vias[0]), hop(right, 1, vias[1])].concat();
        let code = here.try_route(RTN_UNICAST, to, "", &[(RTA_MULTIPATH, &hops)]);
        expect(code, 0, "a route of two hops");
        let count = |from: &dyn Fn(u32) -> String, ports: bool| {
            let ways = (0..400u32).filter(|&n| {
                let port = if ports { 1000 + n as u16 } else { 9 };
                let port = port.to_be_bytes();
                let flow = [(RTA_IP_PROTO, &[17u8][..]), (RTA_DPORT, &port)];
                way(here, &from(n), &flow) == Ok("left".into())
            });
            ways.count()
        };
        let many = |n: u32| match v6 {
            false => format!("10.9.{}.{}", n / 200, n % 200 + 1),
            true => format!("fd09::{n:x}"),
        };
        // Three of four destinations go left.
        let lefts = count(&many, false);
        expect((240..=360).contains(&lefts), true, "a share by weight");
        // The ports do not matter unless the policy says so.
        let one = |_| many(1);
        let lefts = count(&one, true);
        expect([0, 400].contains(&lefts), true, "one destination");
        let family = if v6 { "ipv6" } else { "ipv4" };
        here.set(&format!("{family}/fib_multipath_hash_policy"), 1);
        let lefts = count(&one, true);
        expect((240..=360).contains(&lefts), true, "a share by ports");
    }
    // A hop whose link is down is left out.
    here.lower("left");
    for n in 1..20 {
        leads(here, &format!("10.9.0.{n}"), &[], "right");
    }
}

/// Who answers a datagram to `to` from a socket that `set_up` changed.
fn answers(fork: &Fork, to: &str, set_up: impl Fn(&UdpSocket)) -> Option<&'static str> {
    let to: IpAddr = to.parse().unwrap();
    let any = if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let servers = [("left", &fork.left), ("right", &fork.right)].map(|(name, machine)| {
        let server = must(machine.on(|| UdpSocket::bind((to, PORT))), "a server");
        must(server.set_nonblocking(true), "a server that does not wait");
        (name, server)
    });
    let socket = must(fork.here.on(|| UdpSocket::bind(any)), "a client");
    set_up(&socket);
    let port = must(socket.local_addr(), "the client's port").port();
    let mut asked: Option<Instant> = None;
    let mut answer = None;
    // A datagram may get lost, for example while the neighbour is looked up.
    eventually("a question at one of the two", || {
        if asked.is_none_or(|at| at.elapsed() >= Duration::from_millis(100)) {
            must(socket.send_to(b"who", (to, PORT)), "a question");
            asked = Some(Instant::now());
        }
        // One that an earlier client sent may still come.
        let is_ours = |server: &UdpSocket| {
            let from = server.recv_from(&mut [0; 8]);
            from.is_ok_and(|(_, from)| from.port() == port)
        };
        answer = servers
            .iter()
            .find(|(_, server)| is_ours(server))
            .map(|(name, _)| *name);
        answer.is_some()
    });
    answer
}

/// The marks of sockets, and the devices they are bound to.
fn marks() {
    let fork = Fork::parted();
    let here = &fork.here;
    let table = TABLE.to_ne_bytes();
    let mark = 0x51820u32.to_ne_bytes();
    for v6 in [false, true] {
        let attributes = [(FRA_FWMARK, &mark[..]), (FRA_TABLE, &table)];
        let act = (TO_TABLE, 0);
        let code = rule(here, RTM_NEWRULE, v6, (0, 0), act, &attributes);
        expect(code, 0, "a rule of a mark");
    }
    let set_mark = |socket: &UdpSocket| {
        let set = set_opt(socket, SOL_SOCKET, SO_MARK, &0x51820u32);
        must(set, "SO_MARK");
        let got = must(get_int(socket, SOL_SOCKET, SO_MARK), "SO_MARK");
        expect(got, 0x51820, "the mark set");
    };
    for to in ["10.9.0.1", "fd09::1"] {
        expect(answers(&fork, to, |_| {}), Some("right"), "without a mark");
        expect(answers(&fork, to, set_mark), Some("left"), "with a mark");
    }
    // A stream of a marked socket.
    let server = fork.left.on(|| TcpListener::bind(("10.9.0.1", PORT)));
    let server = must(server, "a listener");
    let socket = here.on(|| net::socket(AF_INET, net::SOCK_STREAM));
    let socket = must(socket, "a socket");
    must(set_opt(&socket, SOL_SOCKET, SO_MARK, &0x51820u32), "a mark");
    let to: SocketAddr = format!("10.9.0.1:{PORT}").parse().unwrap();
    must(net::connect(&socket, to), "a marked connection");
    let (_, peer) = must(server.accept(), "its other end");
    expect(peer.ip().to_string(), "10.1.0.1".into(), "its source");

    // Two sockets on one port, each bound to its device.
    let bound = |name: &'static str| {
        here.on(|| {
            let socket = must(net::socket(AF_INET, net::SOCK_DGRAM), "a socket");
            let mut device = [0u8; 16];
            device[..name.len()].copy_from_slice(name.as_bytes());
            let set = set_opt(&socket, SOL_SOCKET, SO_BINDTODEVICE, &device);
            must(set, "SO_BINDTODEVICE");
            let any: SocketAddr = format!("0.0.0.0:{PORT}").parse().unwrap();
            must(net::bind(&socket, any), "one of two sockets on a port");
            UdpSocket::from(socket)
        })
    };
    for (name, machine, to) in [
        ("left", &fork.left, "10.1.0.1"),
        ("right", &fork.right, "10.2.0.1"),
    ] {
        let sockets = [bound("left"), bound("right")];
        let there = must(machine.on(|| UdpSocket::bind("0.0.0.0:0")), "a client");
        must(there.send_to(name.as_bytes(), (to, PORT)), "a datagram");
        let index = usize::from(name == "right");
        let mut bytes = [0; 8];
        let timeout = Some(Duration::from_secs(3));
        must(sockets[index].set_read_timeout(timeout), "a timeout");
        let length = must(sockets[index].recv(&mut bytes), "what came by it");
        expect(&bytes[..length], name.as_bytes(), "the datagram");
        must(sockets[1 - index].set_nonblocking(true), "no waiting");
        let other = sockets[1 - index].recv(&mut bytes).map_err(|e| e.kind());
        expect(other, Err(ErrorKind::WouldBlock), "the other socket");
    }
}

/// Where a datagram came in, and by where the answer goes.
fn packet_information() {
    let fork = Fork::parted();
    let (here, left) = (&fork.here, &fork.left);
    here.address("left", "10.1.0.5/24");
    let timeout = Some(Duration::from_secs(3));
    let index = (here.index("left") as u32).to_ne_bytes();

    let wild = must(here.on(|| UdpSocket::bind(("0.0.0.0", PORT))), "a socket");
    must(wild.set_read_timeout(timeout), "a timeout");
    must(set_int(&wild, IPPROTO_IP, IP_PKTINFO, 1), "IP_PKTINFO");
    let there = must(left.on(|| UdpSocket::bind("10.1.0.2:0")), "a client");
    must(there.set_read_timeout(timeout), "a timeout");
    must(there.send_to(b"hi", ("10.1.0.5", PORT)), "a datagram");
    let (_, info, from) = told(&wild, &mut [0; 64], IPPROTO_IP, IP_PKTINFO);
    let want = [&index[..], &[10, 1, 0, 5], &[10, 1, 0, 5]].concat();
    expect(&info, &want, "where an IPv4 datagram came in");
    // The answer from the address that was asked.
    let info = [[0; 4], [10, 1, 0, 5], [0; 4]].concat();
    let pktinfo = (IPPROTO_IP, IP_PKTINFO);
    must(send_with(&wild, from, pktinfo, &info, b"hi"), "an answer");
    let (_, from) = must(there.recv_from(&mut [0; 8]), "the answer");
    expect(from.to_string(), format!("10.1.0.5:{PORT}"), "its source");
    let info = [[0; 4], [10, 66, 0, 1], [0; 4]].concat();
    let sent = send_with(&wild, from, pktinfo, &info, b"hi");
    let code = sent.map_err(|error| error.raw_os_error());
    expect(
        code,
        Err(Some(ENETUNREACH)),
        "an answer from another machine",
    );
    // Out of the interface said, where the table leads to the other.
    let server = must(left.on(|| UdpSocket::bind(("10.9.0.1", PORT))), "a server");
    must(server.set_read_timeout(timeout), "a timeout");
    let by_table = TABLE.to_ne_bytes();
    let attributes = [(FRA_OIFNAME, &b"left\0"[..]), (FRA_TABLE, &by_table)];
    let act = (TO_TABLE, 0);
    let code = rule(here, RTM_NEWRULE, false, (0, 0), act, &attributes);
    expect(code, 0, "a rule");
    let info = [index, [0; 4], [0; 4]].concat();
    let to: SocketAddr = format!("10.9.0.1:{PORT}").parse().unwrap();
    must(send_with(&wild, to, pktinfo, &info, b"hi"), "a datagram");
    let (_, from) = must(server.recv_from(&mut [0; 8]), "a datagram");
    let sources = ["10.1.0.1", "10.1.0.5"].map(|ip| ip.parse::<IpAddr>().unwrap());
    expect(sources.contains(&from.ip()), true, "the source it got");
    drop(wild);

    let wild = must(here.on(|| UdpSocket::bind(("::", PORT))), "a socket");
    must(wild.set_read_timeout(timeout), "a timeout");
    must(
        set_int(&wild, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1),
        "IPV6_RECVPKTINFO",
    );
    let there = must(left.on(|| UdpSocket::bind("[fd01::2]:0")), "a client");
    must(there.set_read_timeout(timeout), "a timeout");
    must(there.send_to(b"hi", ("fd01::1", PORT)), "a datagram");
    let (_, info, from) = told(&wild, &mut [0; 64], IPPROTO_IPV6, IPV6_PKTINFO);
    let source = octets("fd01::1".parse().unwrap()).1;
    let want = [&source[..], &index].concat();
    expect(&info, &want, "where an IPv6 datagram came in");
    let pktinfo = (IPPROTO_IPV6, IPV6_PKTINFO);
    must(send_with(&wild, from, pktinfo, &info, b"hi"), "an answer");
    let (_, from) = must(there.recv_from(&mut [0; 8]), "the answer");
    expect(from.ip().to_string(), "fd01::1".into(), "its source");
}

/// Sockets with addresses of other machines.
fn strangers() {
    let fork = Fork::parted();
    let here = &fork.here;
    let to: SocketAddr = format!("10.66.0.1:{PORT}").parse().unwrap();
    let socket = || {
        let socket = here.on(|| net::socket(AF_INET, net::SOCK_DGRAM));
        UdpSocket::from(must(socket, "a socket"))
    };
    net::must_fail(net::bind(&socket(), to), EADDRNOTAVAIL, "a bind");
    let free = socket();
    must(set_int(&free, IPPROTO_IP, IP_FREEBIND, 1), "IP_FREEBIND");
    must(net::bind(&free, to), "a bind to an address to come");
    drop(free);
    // One that speaks for another machine, as a proxy does.
    let other = socket();
    must(set_int(&other, IPPROTO_IP, IP_TRANSPARENT, 1), "its option");
    must(net::bind(&other, to), "a bind as another machine");
    let timeout = Some(Duration::from_secs(3));
    let server = fork.right.on(|| UdpSocket::bind(("10.9.0.1", PORT)));
    let server = must(server, "a server");
    must(server.set_read_timeout(timeout), "a timeout");
    must(other.send_to(b"hi", ("10.9.0.1", PORT)), "a datagram");
    let (_, from) = must(server.recv_from(&mut [0; 8]), "a datagram");
    expect(from, to, "the source it claims");
    // The answer comes to it once everything there is said to be local.
    let table = 5000u32.to_ne_bytes();
    let mut body = rtmsg(AF_INET as u8, 0);
    body[6] = RT_SCOPE_HOST;
    body[7] = RTN_LOCAL;
    let lo = here.index("lo").to_ne_bytes();
    let attributes = [(RTA_OIF, &lo[..]), (RTA_TABLE, &table)];
    let code = here.ask(RTM_NEWROUTE, CREATE, &body, &attributes);
    expect(code, 0, "everything local");
    let attributes = [(FRA_IIFNAME, &b"right\0"[..]), (FRA_TABLE, &table)];
    let act = (TO_TABLE, 0);
    let code = rule(here, RTM_NEWRULE, false, (0, 0), act, &attributes);
    expect(code, 0, "a rule of what comes in");
    must(other.set_read_timeout(timeout), "a timeout");
    must(server.send_to(b"yes", from), "an answer");
    let (_, from) = must(other.recv_from(&mut [0; 8]), "the answer");
    expect(from.ip().to_string(), "10.9.0.1".into(), "who answers");
}

/// What a route says of its path.
fn metrics() {
    let fork = Fork::new();
    let here = &fork.here;
    let mtu = nest(&[
        (RTAX_MTU, &1200u32.to_ne_bytes()),
        (RTAX_HOPLIMIT, &7u32.to_ne_bytes()),
    ]);
    let more = [(RTA_METRICS, &mtu[..]), (RTA_PREFSRC, &[10, 1, 0, 1])];
    let code = here.try_route(RTN_UNICAST, "10.9.0.0/16", "10.2.0.2", &more);
    expect(code, 0, "a route with metrics");
    let server = fork.right.on(|| TcpListener::bind(("10.9.0.1", PORT)));
    let _server = must(server, "a listener");
    let asking = fork.right.forget("default");
    expect(asking, 0, "the way back");
    fork.right.route("10.1.0.0/24", "10.2.0.1");
    let stream = here.on(|| TcpStream::connect(("10.9.0.1", PORT)));
    let stream = must(stream, "a connection");
    let source = must(stream.local_addr(), "its source").ip();
    expect(
        source.to_string(),
        "10.1.0.1".into(),
        "the source preferred",
    );
    let got = must(get_int(&stream, IPPROTO_IP, IP_MTU), "IP_MTU");
    expect(got, 1200, "the MTU of the route");
}

/// Dumps that ask for a part, and what a refusal says.
fn strict() {
    const SOL_NETLINK: i32 = 270;
    const NETLINK_EXT_ACK: i32 = 11;
    const NETLINK_GET_STRICT_CHK: i32 = 12;
    const NLMSGERR_ATTR_MSG: u16 = 1;
    let fork = Fork::parted();
    let here = &fork.here;
    for option in [NETLINK_EXT_ACK, NETLINK_GET_STRICT_CHK] {
        let set = set_int(&here.netlink, SOL_NETLINK, option, 1);
        must(set, "an option of netlink");
    }
    let mut body = route_dump();
    let table = TABLE.to_ne_bytes();
    let request = |body: &[u8]| Request::new(RTM_GETROUTE, NLM_F_DUMP, 5, body);
    let ask = request(&body).attr(RTA_TABLE, &table);
    let found = dump(&here.netlink, ask, RTM_NEWROUTE, 5);
    expect(found.len(), 1, "the routes of one table");
    body[7] = RTN_LOCAL;
    let found = dump(&here.netlink, request(&body), RTM_NEWROUTE, 5);
    let local = found.iter().all(|route| route.body[7] == RTN_LOCAL);
    expect(local && !found.is_empty(), true, "the local routes");
    body[7] = 0;
    let index = here.index("left").to_ne_bytes();
    let ask = request(&body).attr(RTA_OIF, &index);
    let found = dump(&here.netlink, ask, RTM_NEWROUTE, 5);
    let by_left = found
        .iter()
        .all(|route| route.attr(12, RTA_OIF).as_deref() == Some(&index));
    expect(by_left && !found.is_empty(), true, "the routes by one link");

    // A table that is not there, which the end of the dump tells.
    for (family, name) in [(AF_INET, "ipv4"), (AF_INET6, "ipv6")] {
        body[0] = family as u8;
        let ask = request(&body).attr(RTA_TABLE, &4711u32.to_ne_bytes());
        let why = format!("{name}: FIB table does not exist");
        let refused = refused_dump(&here.netlink, ask);
        expect(refused, (ENOENT, why), "a table that is not there");
    }

    // A gateway no link leads to.
    let (_, to) = octets("10.50.0.0".parse().unwrap());
    let mut body = rtmsg(AF_INET as u8, 16);
    body[6] = 0;
    let request = Request::new(RTM_NEWROUTE, CREATE, 6, &body);
    request
        .attr(RTA_DST, &to)
        .attr(RTA_GATEWAY, &[10, 50, 0, 1])
        .send(&here.netlink);
    let answers = netlink::receive(&here.netlink);
    let (code, _) = answers[0].error();
    expect(code, -ENETUNREACH, "a gateway on no link");
    let capped = answers[0].flags & 0x100 != 0;
    let asked = u32::from_ne_bytes(answers[0].body[4..8].try_into().unwrap()) as usize;
    let at = 4 + if capped { 16 } else { asked };
    let text = answers[0].attr(at, NLMSGERR_ATTR_MSG).expect("a reason");
    let text = String::from_utf8_lossy(&text)
        .trim_end_matches('\0')
        .to_string();
    expect(text, "Nexthop has invalid gateway".into(), "the reason");
}

/// Neighbors whose addresses are given, and addresses answered for.
fn neighbors() {
    let fork = Fork::new();
    let here = &fork.here;
    let ndmsg = |family: i32, state: u16, flags: u8, name: &str, machine: &Machine| {
        let mut body = [0u8; 12];
        body[0] = family as u8;
        body[4..8].copy_from_slice(&machine.index(name).to_ne_bytes());
        body[8..10].copy_from_slice(&state.to_ne_bytes());
        body[10] = flags;
        body
    };
    // An address nobody has, at the station of the left machine: it gets
    // the packets, and forwards them to itself where it has the address.
    let station = link_of(&fork.left.netlink, fork.left.index("up"), 3);
    let station = station.attr(16, IFLA_ADDRESS).expect("a station");
    let body = ndmsg(AF_INET, NUD_PERMANENT, 0, "left", here);
    let attributes = [(NDA_DST, &[10, 1, 0, 77][..]), (NDA_LLADDR, &station)];
    let code = here.ask(RTM_NEWNEIGH, CREATE, &body, &attributes);
    expect(code, 0, "a neighbor set by hand");
    let code = here.ask(RTM_NEWNEIGH, CREATE, &body, &attributes);
    expect(code, -EEXIST, "the same again");
    here.route("10.9.0.0/16", "10.1.0.77");
    expect(answers(&fork, "10.9.0.1", |_| {}), Some("left"), "by it");

    // A router answers for addresses that lie behind it.
    let there = &fork.left;
    here.set("ipv4/ip_forward", 1);
    here.set("ipv6/conf/all/forwarding", 1);
    here.route("10.1.0.99", "10.2.0.2");
    here.route("fd01::99", "fd02::2");
    for (family, address, proxied) in [
        (AF_INET, "10.1.0.99", "ipv4/conf/left/proxy_arp"),
        (AF_INET6, "fd01::99", "ipv6/conf/left/proxy_ndp"),
    ] {
        here.set(proxied, i32::from(family == AF_INET6));
        let (_, bytes) = octets(address.parse().unwrap());
        let body = ndmsg(family, 0, NTF_PROXY, "left", here);
        let code = here.ask(RTM_NEWNEIGH, CREATE, &body, &[(NDA_DST, &bytes)]);
        expect(code, 0, "an address answered for");
        let any = if family == AF_INET {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = must(there.on(|| UdpSocket::bind(any)), "a socket");
        must(socket.send_to(b"hi", (address, PORT)), "a datagram");
        let resolved = || {
            let mut ask = [0; 12];
            ask[0] = family as u8;
            let request = Request::new(RTM_GETNEIGH, NLM_F_DUMP, 4, &ask);
            dump(&there.netlink, request, RTM_NEWNEIGH, 4)
                .iter()
                .any(|entry| {
                    entry.attr(12, NDA_DST).as_ref() == Some(&bytes)
                        && entry.attr(12, NDA_LLADDR).is_some()
                })
        };
        eventually("an answer for another", resolved);
    }
}

/// What root alone may do.
fn privileges() {
    let socket = must(net::socket(AF_INET, net::SOCK_DGRAM), "a socket");
    let netlink = netlink::open(0);
    become_user(1000, 1000, &[]);
    for (level, name) in [(SOL_SOCKET, SO_MARK), (IPPROTO_IP, IP_TRANSPARENT)] {
        net::must_fail(set_int(&socket, level, name, 1), EPERM, "an option");
    }
    must(set_int(&socket, IPPROTO_IP, IP_FREEBIND, 1), "IP_FREEBIND");
    let mut body = [0; 12];
    body[0] = AF_INET as u8;
    body[7] = RTN_BLACKHOLE;
    let request = Request::new(RTM_NEWRULE, CREATE, 8, &body);
    expect(ask(&netlink, request, RTM_NEWRULE, 8), -EPERM, "a rule");
}

/// An interface without an address: what leaves by it is from the address of
/// another one.
fn unnumbered() {
    let here = Machine::new();
    for name in ["bare", "other"] {
        expect(here.add("dummy", name, &[], &[]), 0, "a dummy");
        here.raise(name);
    }
    let index = here.index("bare").to_ne_bytes();
    let route = here.try_route(RTN_UNICAST, "10.8.0.0/24", "", &[(RTA_OIF, &index)]);
    expect(route, 0, "a route");
    let from = |own: &str| {
        let socket = must(here.on(|| UdpSocket::bind((own, 0))), "a socket");
        must(socket.send_to(b"from", ("10.8.0.1", 9)), "a datagram");
        must(socket.connect(("10.8.0.1", 9)), "connect");
        must(socket.local_addr(), "its address").ip().to_string()
    };
    here.address("other", "10.9.0.2/24");
    expect(from("0.0.0.0"), "10.9.0.2".into(), "the only address");
    expect(from("10.9.0.2"), "10.9.0.2".into(), "the address bound to");
    here.address("lo", "10.9.0.1/32");
    expect(from("0.0.0.0"), "10.9.0.1".into(), "that of the machine");
    here.address("bare", "10.8.0.2/24");
    expect(from("0.0.0.0"), "10.8.0.2".into(), "its own");
}

fn main() {
    rules();
    unnumbered();
    actions();
    routes();
    gateways();
    own_gateway();
    hops();
    hops_of_ipv6();
    requests();
    marks();
    packet_information();
    strangers();
    metrics();
    strict();
    neighbors();
    losses();
    privileges();
}
