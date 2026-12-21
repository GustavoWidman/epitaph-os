//! The text of the `/proc/net` files about interfaces, routes and
//! neighbors, in Linux's formats.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::{
    fmt::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use net::{
    conf::V6,
    neighbor::State,
    route::{protocol, scope, table, Kind as RouteKind, Route},
    wire::{ethernet::Mac, ndp},
};

use super::{
    config::{Config, Link},
    mac_text, neighbor, Kind,
};
use crate::namespace::Net;

/// Linux pads each line of `/proc/net/route` to this width.
const ROUTE_LINE: usize = 127;

const RTF_UP: u32 = 0x1;
const RTF_GATEWAY: u32 = 0x2;
const RTF_HOST: u32 = 0x4;
const RTF_REJECT: u32 = 0x200;
const RTF_DEFAULT: u32 = 0x1_0000;
const RTF_ADDRCONF: u32 = 0x4_0000;
const RTF_EXPIRES: u32 = 0x40_0000;
const RTF_LOCAL: u32 = 0x8000_0000;

/// `ATF_COM`: the hardware address is known.
const ATF_COM: u32 = 0x2;

/// `/proc/net/dev`: every interface's counters.
pub fn dev(net: &Net) -> String {
    let mut out = String::from(
        "Inter-|   Receive                                                |  Transmit\n \
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    );
    for link in &net.config().links {
        let interface = &link.interface;
        let stats = interface.stats();
        let _ = writeln!(
            out,
            "{:>6}: {:7} {:7} {:4} {:4} {:4} {:5} {:10} {:9} {:8} {:7} {:4} {:4} {:4} {:5} {:7} {:10}",
            interface.name.as_str(),
            stats.rx_bytes,
            stats.rx_packets,
            stats.rx_errors,
            stats.rx_dropped,
            0,
            0,
            0,
            stats.rx_multicast,
            stats.tx_bytes,
            stats.tx_packets,
            stats.tx_errors,
            stats.tx_dropped,
            0,
            0,
            0,
            0
        );
    }
    out
}

/// An IPv4 address as `/proc/net/route` prints it: the bytes in network
/// order read as a number of the machine's.
fn word(addr: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(addr.octets())
}

fn device(config: &Config, route: &Route) -> String {
    config.link(route.oif).map_or(String::from("*"), |link| {
        String::from(link.interface.name.as_str())
    })
}

/// `/proc/net/route`: the IPv4 routes of the main table but broadcast and
/// multicast ones.
pub fn route(net: &Net) -> String {
    let config = net.config();
    let mut out = String::new();
    let line = |out: &mut String, text: &str| {
        let _ = writeln!(out, "{text:<ROUTE_LINE$}");
    };
    line(
        &mut out,
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
    );
    for route in config.routes.list(|route| route.table == table::MAIN) {
        let IpAddr::V4(dst) = route.dst.addr() else {
            continue;
        };
        if matches!(route.kind, RouteKind::Broadcast | RouteKind::Multicast) {
            continue;
        }
        let gateway = match route.gateway {
            Some(IpAddr::V4(gateway)) => gateway,
            _ => Ipv4Addr::UNSPECIFIED,
        };
        let mut flags = RTF_UP;
        if matches!(route.kind, RouteKind::Unreachable | RouteKind::Prohibit) {
            flags |= RTF_REJECT;
        }
        if route.gateway.is_some() {
            flags |= RTF_GATEWAY;
        }
        if route.dst.len() == 32 {
            flags |= RTF_HOST;
        }
        let mask = u32::MAX
            .checked_shl(32 - u32::from(route.dst.len()))
            .unwrap_or(0);
        let text = alloc::format!(
            "{}\t{:08X}\t{:08X}\t{:04X}\t0\t0\t{}\t{:08X}\t0\t0\t0",
            device(&config, route),
            word(dst),
            word(gateway),
            flags,
            route.metric as i32,
            word(Ipv4Addr::from(mask)),
        );
        line(&mut out, &text);
    }
    out
}

/// `/proc/net/arp`: the IPv4 neighbors.
pub fn arp(net: &Net) -> String {
    let config = net.config();
    let mut out = String::from(
        "IP address       HW type     Flags       HW address            Mask     Device\n",
    );
    for neighbor in neighbor::entries(net) {
        let IpAddr::V4(addr) = neighbor.key.addr else {
            continue;
        };
        let Some(link) = config.link(neighbor.key.ifindex) else {
            continue;
        };
        let flags = match neighbor.state {
            State::Incomplete | State::Failed => 0,
            _ => ATF_COM,
        };
        let mac = mac_text(neighbor.mac.unwrap_or_default());
        let _ = writeln!(
            out,
            "{:<16} 0x{:<10x}0x{:<10x}{:<17}     {:<8} {}",
            alloc::format!("{addr}"),
            link.interface.kind.hardware_type(),
            flags,
            mac,
            "*",
            link.interface.name.as_str(),
        );
    }
    out
}

/// An IPv6 address as Linux's `%pi6` prints it: 32 hexadecimal digits.
fn hex6(out: &mut String, addr: Ipv6Addr) {
    for byte in addr.octets() {
        let _ = write!(out, "{byte:02x}");
    }
}

/// `/proc/net/anycast6`: one membership per subnet, counted by address.
pub fn anycast6(net: &Net) -> String {
    let config = net.config();
    let mut out = String::new();
    for link in &config.links {
        let mut users = BTreeMap::new();
        for addr in config
            .addresses_of(link.index())
            .filter_map(|a| a.anycast(link))
        {
            *users.entry(addr).or_insert(0usize) += 1;
        }
        for (addr, count) in users {
            let _ = write!(
                out,
                "{:<4} {:<15} ",
                link.index(),
                link.interface.name.as_str()
            );
            hex6(&mut out, addr);
            let _ = writeln!(out, " {count:5}");
        }
    }
    out
}

/// `/proc/net/if_inet6`: the IPv6 addresses.
pub fn if_inet6(net: &Net) -> String {
    let config = net.config();
    let mut out = String::new();
    for address in &config.addresses {
        let IpAddr::V6(addr) = address.addr else {
            continue;
        };
        let Some(link) = config.link(address.ifindex) else {
            continue;
        };
        // Linux's `IPV6_ADDR_*` scope bits, which differ from `ifa_scope`.
        let scope = match addr.segments()[0] {
            _ if addr.is_loopback() => 0x10,
            first if first & 0xffc0 == 0xfe80 => 0x20,
            first if first & 0xffc0 == 0xfec0 => 0x40,
            _ => 0,
        };
        hex6(&mut out, addr);
        let _ = writeln!(
            out,
            " {:02x} {:02x} {:02x} {:02x} {:>8}",
            address.ifindex,
            address.prefix_len,
            scope,
            address.flags & 0xff,
            link.interface.name.as_str(),
        );
    }
    out
}

/// `/proc/net/ipv6_route`: the IPv6 routes of every table.
pub fn ipv6_route(net: &Net) -> String {
    let config = net.config();
    let mut out = String::new();
    for route in config.routes.list(|route| route.dst.addr().is_ipv6()) {
        let IpAddr::V6(dst) = route.dst.addr() else {
            continue;
        };
        let gateway = match route.gateway {
            Some(IpAddr::V6(gateway)) => gateway,
            _ => Ipv6Addr::UNSPECIFIED,
        };
        let mut flags = RTF_UP;
        match route.kind {
            RouteKind::Local => flags |= RTF_LOCAL,
            RouteKind::Unreachable | RouteKind::Prohibit => flags |= RTF_REJECT,
            _ => {}
        }
        if route.gateway.is_some() {
            flags |= RTF_GATEWAY;
            if route.protocol == protocol::RA {
                flags |= RTF_ADDRCONF | RTF_DEFAULT;
            }
        }
        let ends = |(timed, until): &(Route, Option<_>)| timed == route && until.is_some();
        if config.timed_routes.iter().any(ends) {
            flags |= RTF_EXPIRES;
        }
        hex6(&mut out, dst);
        let _ = write!(out, " {:02x} ", route.dst.len());
        hex6(&mut out, Ipv6Addr::UNSPECIFIED);
        out.push_str(" 00 ");
        hex6(&mut out, gateway);
        let name = match route.kind {
            RouteKind::Local => String::from("lo"),
            _ => config.link(route.oif).map_or(String::from("lo"), |link| {
                String::from(link.interface.name.as_str())
            }),
        };
        let _ = writeln!(
            out,
            " {:08x} {:08x} {:08x} {:08x} {:>8}",
            route.metric, 1, 0, flags, name
        );
    }
    out
}

/// `/proc/net/rt_cache`, which has had no entries since Linux lost its route
/// cache.
pub fn rt_cache(_net: &Net) -> String {
    let header = "Iface\tDestination\tGateway \tFlags\t\tRefCnt\tUse\tMetric\tSource\t\tMTU\tWindow\tIRTT\tTOS\tHHRef\tHHUptod\tSpecDst";
    alloc::format!("{header:<ROUTE_LINE$}\n")
}

/// The IPv4 routes of each table that has some, sorted by destination and
/// the longest prefix last.
fn tables(config: &Config) -> Vec<(u32, Vec<&Route>)> {
    let mut routes = config.routes.list(|route| route.dst.addr().is_ipv4());
    routes.sort_by_key(|route| (route.table, route.dst.addr(), route.dst.len()));
    let mut tables: Vec<(u32, Vec<&Route>)> = Vec::new();
    for route in routes {
        match tables.last_mut() {
            Some((id, routes)) if *id == route.table => routes.push(route),
            _ => tables.push((route.table, alloc::vec![route])),
        }
    }
    tables
}

fn table_title(id: u32) -> String {
    match id {
        table::MAIN => "Main:".into(),
        table::LOCAL => "Local:".into(),
        id => alloc::format!("Id {id}:"),
    }
}

/// `/proc/net/fib_trie`: the IPv4 routes of every table by address, under
/// one node. Programs look for the leaves, which are as on Linux.
pub fn fib_trie(net: &Net) -> String {
    let mut out = String::new();
    for (id, routes) in tables(&net.config()) {
        let _ = writeln!(out, "{}", table_title(id));
        let leaves = leaves(&routes);
        let _ = writeln!(out, "  +-- 0.0.0.0/0 0 0 {leaves}");
        let mut leaf = None;
        for route in routes {
            let addr = route.dst.addr();
            if leaf != Some(addr) {
                let _ = writeln!(out, "     |-- {addr}");
                leaf = Some(addr);
            }
            let scope = match route.scope {
                scope::UNIVERSE => "universe".into(),
                200 => "site".into(),
                scope::LINK => "link".into(),
                scope::HOST => "host".into(),
                255 => "nowhere".into(),
                scope => alloc::format!("scope={scope}"),
            };
            let kind = match route.kind {
                RouteKind::Unicast => "UNICAST",
                RouteKind::Local => "LOCAL",
                RouteKind::Broadcast => "BROADCAST",
                RouteKind::Anycast => "ANYCAST",
                RouteKind::Multicast => "MULTICAST",
                RouteKind::Blackhole => "BLACKHOLE",
                RouteKind::Unreachable => "UNREACHABLE",
                RouteKind::Prohibit => "PROHIBIT",
                RouteKind::Throw => "THROW",
            };
            let _ = write!(out, "        /{} {scope} {kind}", route.dst.len());
            if route.tos != 0 {
                let _ = write!(out, " tos={}", route.tos);
            }
            out.push('\n');
        }
    }
    out
}

/// The addresses that `routes`, sorted by them, start at.
fn leaves(routes: &[&Route]) -> usize {
    let mut addrs: Vec<IpAddr> = routes.iter().map(|route| route.dst.addr()).collect();
    addrs.dedup();
    addrs.len()
}

/// `/proc/net/fib_triestat`
pub fn fib_triestat(net: &Net) -> String {
    let leaf = core::mem::size_of::<Route>();
    let mut out =
        alloc::format!("Basic info: size of leaf: {leaf} bytes, size of tnode: {leaf} bytes.\n");
    for (id, routes) in tables(&net.config()) {
        let leaves = leaves(&routes);
        let _ = write!(
            out,
            "{}\n\tAver depth:     1.00\n\tMax depth:      1\n\tLeaves:         {leaves}\n\
             \tPrefixes:       {}\n\tInternal nodes: 1\n\tPointers: {leaves}\n\
             Null ptrs: 0\nTotal size: {}  kB\n",
            table_title(id),
            routes.len(),
            (routes.len() * leaf).div_ceil(1024),
        );
    }
    out
}

/// The multicast groups of `link` whose packets this machine takes, and how
/// many ask for each.
pub(super) fn groups(net: &Net, config: &Config, link: &Link) -> BTreeMap<IpAddr, usize> {
    const ALL_SYSTEMS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);
    let v4 = link.is_up().then_some(IpAddr::V4(ALL_SYSTEMS));
    let mut v6: Vec<Ipv6Addr> = Vec::new();
    if link.is_up() && !link.conf6.disabled() {
        v6.push(ndp::ALL_NODES);
        if link.conf6.get(V6::Forwarding) != 0 {
            v6.push(ndp::ALL_ROUTERS);
        }
        for address in config.addresses_of(link.index()) {
            if let IpAddr::V6(addr) = address.addr {
                v6.push(ndp::solicited_node(addr));
                v6.extend(address.anycast(link).map(ndp::solicited_node));
            }
        }
        v6.sort_unstable();
        v6.dedup();
    }
    let mut groups: BTreeMap<_, _> = v4
        .into_iter()
        .chain(v6.into_iter().map(IpAddr::V6))
        .map(|addr| (addr, 1))
        .collect();
    for (group, members) in net.inet.groups.snapshot(link.index()) {
        *groups.entry(group).or_default() += members.len();
    }
    groups
}

/// The multicast addresses `link` takes, and how many ask for each. Several
/// IP groups can have the same one.
pub(super) fn hardware_groups(net: &Net, config: &Config, link: &Link) -> BTreeMap<Mac, u32> {
    let mut addresses: BTreeMap<_, _> = link.multicast.iter().copied().collect();
    for group in groups(net, config, link).into_keys() {
        let mac = match group {
            IpAddr::V4(group) => Mac::ipv4_multicast(group),
            IpAddr::V6(group) => Mac::ipv6_multicast(group),
        };
        *addresses.entry(mac).or_default() += 1;
    }
    addresses
}

/// `/proc/net/dev_mcast`: the hardware addresses of those groups.
pub fn dev_mcast(net: &Net) -> String {
    let config = net.config();
    let mut out = String::new();
    for link in &config.links {
        if link.interface.kind != Kind::Ethernet {
            continue;
        }
        for (mac, users) in hardware_groups(net, &config, link) {
            let _ = write!(
                out,
                "{:<4} {:<15} {:<5} {:<5} ",
                link.index(),
                link.interface.name.as_str(),
                users,
                u32::from(link.global_multicast.contains(&mac))
            );
            for byte in mac.0 {
                let _ = write!(out, "{byte:02x}");
            }
            out.push('\n');
        }
    }
    out
}

/// `/proc/net/igmp`: the IPv4 groups of each interface.
pub fn igmp(net: &Net) -> String {
    let config = net.config();
    let mut out = String::from("Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n");
    for link in &config.links {
        let groups: Vec<_> = groups(net, &config, link)
            .into_iter()
            .filter_map(|(group, count)| match group {
                IpAddr::V4(group) => Some((group, count)),
                IpAddr::V6(_) => None,
            })
            .collect();
        if groups.is_empty() {
            continue;
        }
        let name = link.interface.name.as_str();
        let count = groups.len();
        let version = net.inet.groups.querier(link.index());
        let _ = writeln!(
            out,
            "{}\t{name:<10}: {count:5}      V{version}",
            link.index()
        );
        for (group, users) in groups {
            let _ = writeln!(
                out,
                "\t\t\t\t{:08X} {:5} 0:00000000\t\t0",
                word(group),
                users
            );
        }
    }
    out
}

/// `/proc/net/igmp6`: the IPv6 groups of each interface.
pub fn igmp6(net: &Net) -> String {
    let config = net.config();
    let mut out = String::new();
    for link in &config.links {
        for (group, users) in groups(net, &config, link) {
            let IpAddr::V6(group) = group else {
                continue;
            };
            let name = link.interface.name.as_str();
            let _ = write!(out, "{:<4} {name:<15} ", link.index());
            hex6(&mut out, group);
            let _ = writeln!(out, " {:5} {:08X} 0", users, 4);
        }
    }
    out
}

/// `/proc/net/mcfilter`: the sources that sockets want or refuse.
pub fn mcfilter(net: &Net) -> String {
    sources(net, false)
}

/// `/proc/net/mcfilter6`
pub fn mcfilter6(net: &Net) -> String {
    sources(net, true)
}

fn sources(net: &Net, six: bool) -> String {
    let mut out = String::from(if six {
        "Idx Device                Multicast Address                   Source Address    INC    EXC\n"
    } else {
        "Idx Device        MCA        SRC    INC    EXC\n"
    });
    for link in &net.config().links {
        let index = link.index();
        let name = link.interface.name.as_str();
        for (group, members) in net.inet.groups.snapshot(index) {
            if group.is_ipv6() != six {
                continue;
            }
            let mut counts = BTreeMap::new();
            for member in members {
                for source in member.sources {
                    counts.entry(source).or_insert([0usize; 2])[usize::from(member.include)] += 1;
                }
            }
            for (source, [exclude, include]) in counts {
                let _ = write!(out, "{index:3} {name:>6.6}");
                for addr in [group, source] {
                    out.push(' ');
                    match addr {
                        IpAddr::V4(addr) => {
                            let _ = write!(out, "0x{:08x}", u32::from(addr));
                        }
                        IpAddr::V6(addr) => hex6(&mut out, addr),
                    }
                }
                let _ = writeln!(out, " {include:6} {exclude:6}");
            }
        }
    }
    out
}

/// One line per online CPU. Frames wait on one input queue and run there,
/// with no separate processing queue, receive steering or flow limiter.
pub fn softnet(_: &Net) -> String {
    let mut out = String::new();
    for cpu in crate::percpu::all() {
        let [processed, dropped, squeezed, queued] = cpu.backlog.counts();
        let processed = processed.wrapping_add(crate::irq::count::local_packets(cpu.id));
        let _ = writeln!(out,
            "{processed:08x} {dropped:08x} {squeezed:08x} {0:08x} {0:08x} {0:08x} {0:08x} {0:08x} {0:08x} {0:08x} {0:08x} {queued:08x} {1:08x} {queued:08x} {0:08x}",
            0, cpu.id);
    }
    out
}
