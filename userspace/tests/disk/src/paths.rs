//! Where packets go: the addresses, routes, rules, nexthops and neighbors of
//! a machine, with every way there is to set one, and all that the kernel
//! says of them.

use std::collections::BTreeMap;

use cases::identity::expect;
use cases::net::{AF_INET, AF_INET6, AF_UNSPEC};
use cases::netlink::{
    self, ifaddrmsg, route_dump, Message, Request, IFA_ADDRESS, IFA_CACHEINFO, IFA_LOCAL,
    NLM_F_DUMP, NUD_NOARP, RTA_PREFSRC, RTA_TABLE, RTM_DELADDR, RTM_GETADDR, RTM_GETNEIGH,
    RTM_GETROUTE, RTM_NEWADDR, RTM_NEWNEIGH, RTM_NEWROUTE, RTN_UNICAST,
};
use cases::networks::{
    eventually, ipv6_ready, nest, octets, prefix, Machine, CREATE, RTA_EXPIRES, RTA_GATEWAY,
    RTA_PRIORITY,
};

const IFLA_CARRIER: u16 = 33;
const RTM_NEWRULE: u16 = 32;
const RTM_GETRULE: u16 = 34;
const RTM_NEWNEXTHOP: u16 = 104;
const RTM_DELNEXTHOP: u16 = 105;
const RTM_GETNEXTHOP: u16 = 106;

const IFA_LABEL: u16 = 3;
const IFA_FLAGS: u16 = 8;
const IFA_RT_PRIORITY: u16 = 9;
const IFA_F_NODAD: u32 = 2;
/// Random addresses that last some time stand for this one.
const IFA_F_MANAGETEMPADDR: u32 = 0x100;

const RTA_METRICS: u16 = 8;
const RTA_MULTIPATH: u16 = 9;
const RTA_CACHEINFO: u16 = 12;
const RTA_NH_ID: u16 = 30;
const RTAX_MTU: u16 = 2;
const RTN_BLACKHOLE: u8 = 6;
const RTNH_F_LINKDOWN: u8 = 16;

const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_IP_PROTO: u16 = 22;
const FRA_DPORT_RANGE: u16 = 24;
const FR_ACT_TO_TBL: u8 = 1;
const FR_ACT_PROHIBIT: u8 = 8;

const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_BLACKHOLE: u16 = 4;
const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;
/// The nexthops of the machine that have a number of somebody's choice.
const HOP: u32 = 70;
const OTHER_HOP: u32 = 80;
const NOWHERE: u32 = 90;
const GROUP: u32 = 60;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_CACHEINFO: u16 = 3;
const NDA_PROBES: u16 = 4;
const NUD_PERMANENT: u16 = 0x80;
const NTF_PROXY: u8 = 8;

/// A table that nobody has unless somebody makes it.
const TABLE: u32 = 1000;

/// What the kernel says of all of them.
#[derive(Default)]
pub struct Said {
    /// By what it is.
    pub same: BTreeMap<String, String>,
    /// How many seconds something still lasts.
    pub seconds: BTreeMap<String, u32>,
}

impl Said {
    /// Takes in the messages of a dump of `what`, whose attributes begin after
    /// `fixed` bytes. Their order counts as well.
    fn add(&mut self, what: &str, fixed: usize, messages: &[Message]) {
        for (at, message) in messages.iter().enumerate() {
            let body = &message.body[..fixed];
            let mut attributes = message.attrs(fixed);
            let word = |bytes: &[u8], at: usize| {
                u32::from_ne_bytes(bytes[4 * at..4 * at + 4].try_into().unwrap())
            };
            for (kind, value) in &mut attributes {
                let mut last = |which: &str, seconds: u32| {
                    let name = format!("{what} {at}, seconds {which}");
                    self.seconds.insert(name, seconds);
                };
                match (what, *kind) {
                    ("address", IFA_CACHEINFO) => {
                        last("as the first choice", word(value, 0));
                        last("in all", word(value, 1));
                        value.clear();
                    }
                    ("route", RTA_CACHEINFO) => {
                        last("in all", word(value, 2) / 100);
                        value[8..12].fill(0);
                    }
                    ("route", RTA_MULTIPATH) => {
                        // A card finds its link a little after it comes up.
                        let mut hop = 0;
                        while hop < value.len() {
                            value[hop + 2] &= !RTNH_F_LINKDOWN;
                            let len = u16::from_ne_bytes([value[hop], value[hop + 1]]);
                            hop += usize::from(len).next_multiple_of(4);
                        }
                    }
                    ("neighbor", NDA_CACHEINFO | NDA_PROBES) => value.clear(),
                    _ => {}
                }
            }
            let mut body = body.to_vec();
            if what == "route" {
                body[8] &= !RTNH_F_LINKDOWN;
            }
            let said = format!("{body:?} {attributes:?}");
            self.same.insert(format!("{what} {at}"), said);
        }
    }
}

/// All that `machine` says of them.
pub fn look(machine: &Machine) -> Said {
    let dump = |get: u16, new: u16, body: &[u8]| {
        netlink::dump(
            &machine.netlink,
            Request::new(get, NLM_F_DUMP, 5, body),
            new,
            5,
        )
    };
    let mut said = Said::default();
    let addresses = dump(
        RTM_GETADDR,
        RTM_NEWADDR,
        &ifaddrmsg(AF_UNSPEC as u8, 0, 0, 0),
    );
    said.add("address", 8, &addresses);
    said.add(
        "route",
        12,
        &dump(RTM_GETROUTE, RTM_NEWROUTE, &route_dump()),
    );
    said.add("rule", 12, &dump(RTM_GETRULE, RTM_NEWRULE, &[0; 12]));
    said.add("nexthop", 8, &nexthops(machine));
    // The kernel looks again for a neighbor that it found itself.
    let mut set = dump(RTM_GETNEIGH, RTM_NEWNEIGH, &[0; 12]);
    set.retain(|neighbor| {
        let state = u16::from_ne_bytes([neighbor.body[8], neighbor.body[9]]);
        state & (NUD_PERMANENT | NUD_NOARP) != 0
    });
    // Nor do they have an order.
    set.sort_by(|a, b| a.body.cmp(&b.body));
    said.add("neighbor", 12, &set);
    let mut proxies = [0; 12];
    proxies[10] = NTF_PROXY;
    said.add("proxy", 12, &dump(RTM_GETNEIGH, RTM_NEWNEIGH, &proxies));
    said
}

fn nexthops(machine: &Machine) -> Vec<Message> {
    let request = Request::new(RTM_GETNEXTHOP, NLM_F_DUMP, 5, &[0; 8]);
    netlink::dump(&machine.netlink, request, RTM_NEWNEXTHOP, 5)
}

/// Gives card `name` an address with `more`.
fn address(machine: &Machine, name: &str, address: &str, flags: u32, more: &[(u16, &[u8])]) {
    let (host, length) = prefix(address);
    let (family, bytes) = octets(host);
    let body = ifaddrmsg(family, length, 0, machine.index(name));
    let flags = (flags | IFA_F_NODAD).to_ne_bytes();
    let mut attributes = vec![(IFA_LOCAL, &bytes[..]), (IFA_FLAGS, &flags)];
    if !more.iter().any(|(kind, _)| *kind == IFA_ADDRESS) {
        attributes.push((IFA_ADDRESS, &bytes));
    }
    attributes.extend(more);
    let error = machine.ask(RTM_NEWADDR, CREATE, &body, &attributes);
    expect(error, 0, &format!("the address {address}"));
}

/// `struct ifa_cacheinfo` of an address that lasts so many seconds.
fn lasting(preferred: u32, valid: u32) -> Vec<u8> {
    let words = [preferred, valid, 0, 0];
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

/// A `struct rtnexthop` by the gateway `via` out of the interface `index`.
fn hop(index: i32, weight: u8, via: &str) -> Vec<u8> {
    let (_, bytes) = octets(prefix(via).0);
    let gateway = nest(&[(RTA_GATEWAY, &bytes)]);
    let mut hop = (8 + gateway.len() as u16).to_ne_bytes().to_vec();
    hop.extend([0, weight - 1]);
    hop.extend(index.to_ne_bytes());
    hop.extend(gateway);
    hop
}

fn nexthop(machine: &Machine, family: i32, attributes: &[(u16, &[u8])]) {
    let error = machine.ask(
        RTM_NEWNEXTHOP,
        CREATE,
        &[family as u8, 0, 0, 0, 0, 0, 0, 0],
        attributes,
    );
    expect(error, 0, "a nexthop");
}

fn neighbor(machine: &Machine, name: &str, address: &str, state: u16, mac: Option<[u8; 6]>) {
    let (family, bytes) = octets(prefix(address).0);
    let mut body = [0; 12];
    body[0] = family;
    body[4..8].copy_from_slice(&machine.index(name).to_ne_bytes());
    body[8..10].copy_from_slice(&state.to_ne_bytes());
    let mut attributes = vec![(NDA_DST, &bytes[..])];
    match &mac {
        Some(mac) => attributes.push((NDA_LLADDR, mac)),
        None => body[10] = NTF_PROXY,
    }
    let error = machine.ask(RTM_NEWNEIGH, CREATE, &body, &attributes);
    expect(error, 0, &format!("the neighbor {address}"));
}

/// Sets some of each kind by the cards `name` and `other`, which are up. The
/// second may go down and come up again.
pub fn set_up(machine: &Machine, name: &str, other: &str) {
    let (first, second) = (machine.index(name), machine.index(other));
    // No nexthop leads out of a card that has not found its link yet.
    for card in [name, other] {
        let has_link = || machine.link(card).attr(16, IFLA_CARRIER) == Some(vec![1]);
        eventually("the link of a card", has_link);
    }

    address(machine, name, "10.1.0.1/24", 0, &[]);
    address(machine, name, "10.1.0.2/24", 0, &[]);
    let label = format!("{name}:far\0");
    let peer = [10, 1, 9, 9];
    let more = [(IFA_ADDRESS, &peer[..]), (IFA_LABEL, label.as_bytes())];
    address(machine, name, "10.1.8.1/32", 0, &more);
    let (metric, times) = (77u32.to_ne_bytes(), lasting(3600, 7200));
    let more = [(IFA_RT_PRIORITY, &metric[..]), (IFA_CACHEINFO, &times)];
    address(machine, name, "10.1.7.1/24", 0, &more);
    address(machine, other, "10.2.0.1/24", 0, &[]);
    address(machine, name, "fd01::1/64", 0, &[]);
    address(machine, other, "fd02::1/64", 0, &[]);
    let more = [(IFA_CACHEINFO, &times[..])];
    address(machine, name, "fd03::1/64", IFA_F_MANAGETEMPADDR, &more);
    settle(machine, name);
    settle(machine, other);

    let route = |kind: u8, to: &str, via: &str, more: &[(u16, &[u8])]| {
        let error = machine.try_route(kind, to, via, more);
        expect(error, 0, &format!("a route to {to}"));
    };
    route(RTN_UNICAST, "default", "10.1.0.254", &[]);
    let metrics = nest(&[(RTAX_MTU, &1300u32.to_ne_bytes())]);
    let source = [10, 1, 0, 2];
    let more = [
        (RTA_METRICS, &metrics[..]),
        (RTA_PREFSRC, &source),
        (RTA_PRIORITY, &metric),
    ];
    route(RTN_UNICAST, "10.10.0.0/16", "10.1.0.253", &more);
    let hops = [hop(first, 3, "10.1.0.252"), hop(second, 1, "10.2.0.252")].concat();
    route(RTN_UNICAST, "10.11.0.0/16", "", &[(RTA_MULTIPATH, &hops)]);
    route(RTN_BLACKHOLE, "10.12.0.0/16", "", &[]);
    let table = TABLE.to_ne_bytes();
    route(
        RTN_UNICAST,
        "10.13.0.0/16",
        "10.1.0.251",
        &[(RTA_TABLE, &table)],
    );
    route(RTN_UNICAST, "default6", "fd01::ff", &[]);
    route(RTN_BLACKHOLE, "fd12::/16", "", &[]);
    let times = 7200u32.to_ne_bytes();
    route(
        RTN_UNICAST,
        "fd13::/16",
        "fd01::fe",
        &[(RTA_EXPIRES, &times)],
    );
    // Two that are one in the end.
    let hops = [hop(first, 1, "fd01::fd"), hop(second, 2, "fd02::fd")].concat();
    route(RTN_UNICAST, "fd11::/16", "", &[(RTA_MULTIPATH, &hops)]);

    let out = first.to_ne_bytes();
    let number = |number: u32| number.to_ne_bytes();
    for (id, via) in [(HOP, "10.1.0.250"), (OTHER_HOP, "10.1.0.249")] {
        let (_, via) = octets(prefix(via).0);
        let attributes = [
            (NHA_ID, &number(id)[..]),
            (NHA_OIF, &out),
            (NHA_GATEWAY, &via),
        ];
        nexthop(machine, AF_INET, &attributes);
    }
    nexthop(
        machine,
        AF_INET,
        &[(NHA_ID, &number(NOWHERE)), (NHA_BLACKHOLE, &[])],
    );
    // `struct nexthop_grp`, whose weights are one less.
    let member = |id: u32, weight: u8| [&number(id)[..], &[weight - 1, 0, 0, 0]].concat();
    let members = [member(HOP, 5), member(OTHER_HOP, 1)].concat();
    nexthop(
        machine,
        AF_UNSPEC,
        &[(NHA_ID, &number(GROUP)), (NHA_GROUP, &members)],
    );
    for (to, id) in [
        ("10.14.0.0/16", HOP),
        ("10.15.0.0/16", GROUP),
        ("10.16.0.0/16", NOWHERE),
    ] {
        route(RTN_UNICAST, to, "", &[(RTA_NH_ID, &number(id))]);
    }

    let rule = |family: i32, source: u8, action: u8, more: &[(u16, &[u8])]| {
        let mut body = [0; 12];
        (body[0], body[2], body[7]) = (family as u8, source, action);
        let error = machine.ask(RTM_NEWRULE, CREATE, &body, more);
        expect(error, 0, "a rule");
    };
    let in_table = (FRA_TABLE, &table[..]);
    let at = [number(100), number(200), number(300)];
    let from = (FRA_SRC, &source[..]);
    rule(
        AF_INET,
        32,
        FR_ACT_TO_TBL,
        &[from, in_table, (FRA_PRIORITY, &at[0])],
    );
    let ports = [443u16.to_ne_bytes(), 444u16.to_ne_bytes()].concat();
    let by = format!("{name}\0");
    let of_ports = [
        (FRA_PRIORITY, &at[1][..]),
        (FRA_IIFNAME, by.as_bytes()),
        (FRA_IP_PROTO, &[6]),
        (FRA_DPORT_RANGE, &ports),
    ];
    rule(AF_INET, 0, FR_ACT_PROHIBIT, &of_ports);
    let marked = [
        in_table,
        (FRA_PRIORITY, &at[2]),
        (FRA_FWMARK, &at[0]),
        (FRA_FWMASK, &at[1]),
        (FRA_SUPPRESS_PREFIXLEN, &[0, 0, 0, 0]),
    ];
    rule(AF_INET6, 0, FR_ACT_TO_TBL, &marked);

    neighbor(
        machine,
        name,
        "10.1.0.254",
        NUD_PERMANENT,
        Some([2, 0, 0, 0, 9, 1]),
    );
    neighbor(
        machine,
        name,
        "10.1.0.253",
        NUD_NOARP,
        Some([2, 0, 0, 0, 9, 2]),
    );
    neighbor(
        machine,
        name,
        "fd01::ff",
        NUD_PERMANENT,
        Some([2, 0, 0, 0, 9, 3]),
    );
    neighbor(machine, name, "10.1.0.77", 0, None);
    neighbor(machine, name, "fd01::77", 0, None);
}

/// Waits until no other machine is asked for an address of card `name`.
pub fn settle(machine: &Machine, name: &str) {
    eventually("the addresses of IPv6", || ipv6_ready(machine, name, 1));
}

/// Changes some of them under the `number`th kernel, by card `name`. `last` is
/// the nexthop that the last one gave a number, and the new one is returned.
pub fn change(machine: &Machine, number: u32, name: &str, last: Option<u32>) -> u32 {
    let network = |number: u32| format!("10.3.{number}.1/24");
    address(machine, name, &network(number), 0, &[]);
    if let Some(last) = last {
        let (host, length) = prefix(&network(number - 1));
        let (family, bytes) = octets(host);
        let body = ifaddrmsg(family, length, 0, machine.index(name));
        let error = machine.ask(RTM_DELADDR, 0, &body, &[(IFA_LOCAL, &bytes)]);
        expect(error, 0, "the last address goes");
        let error = machine.ask(RTM_DELNEXTHOP, 0, &[0; 8], &[(NHA_ID, &last.to_ne_bytes())]);
        expect(error, 0, "the last nexthop goes");
    }

    let index = machine.index(name).to_ne_bytes();
    let via = [10, 3, number as u8, 2];
    let attributes = [(NHA_OIF, &index[..]), (NHA_GATEWAY, &via)];
    nexthop(machine, AF_INET, &attributes);
    let numbers = nexthops(machine).into_iter().map(|nexthop| {
        let id = nexthop.attr(8, NHA_ID).expect("a nexthop has a number");
        u32::from_ne_bytes(id.try_into().unwrap())
    });
    let chosen = [HOP, OTHER_HOP, NOWHERE, GROUP];
    let new: Vec<u32> = numbers.filter(|id| !chosen.contains(id)).collect();
    if let Some(last) = last {
        expect(new.clone(), vec![last + 1], "the number of a nexthop");
    }
    machine.route(&format!("10.4.{number}.0/24"), &format!("10.3.{number}.2"));
    new[0]
}
