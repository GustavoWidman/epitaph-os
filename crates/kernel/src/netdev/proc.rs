//! The text of the `/proc/net` files about interfaces, routes and
//! neighbors, in Linux's formats.

use alloc::{string::String, vec::Vec};
use core::{
    cell::Cell,
    fmt::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::{Bound, RangeBounds},
};

use abi::Errno;
use cred::UserNs;
use net::{
    conf::V6,
    neighbor::State,
    route::{protocol, scope, table, Kind as RouteKind, Prefix, Route, Spot},
    wire::{ethernet::Mac, ndp},
};

use super::{
    config::{Config, Link},
    mac_text, neighbor, Kind,
};
use crate::{
    fs::text::Place,
    mm::asked,
    namespace::Net,
    procfs::{Key, Lines, Piece},
};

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
pub fn dev(net: &Net, _: &UserNs, piece: &mut Piece) {
    if piece.is_first() {
        piece.lines.push(
            "Inter-|   Receive                                                |  Transmit\n \
             face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
        );
    }
    for link in &net.config().links {
        if !piece.takes(link.index().into()) {
            continue;
        }
        let interface = &link.interface;
        let stats = interface.stats();
        let _ = writeln!(
            piece.lines,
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

/// Has `show` write those routes of a family in table `id` that are part of
/// `piece`, in the order that dumps list them. A table's id is its section.
fn routes_of(
    config: &Config,
    piece: &mut Piece,
    id: u32,
    v6: bool,
    mut show: impl FnMut(&mut Piece, &Route),
) {
    let last = piece.last();
    let after = (last.at == id.into()).then(|| Spot {
        dst: match v6 {
            true => Prefix::masked(Ipv6Addr::from_bits(last.key[1]).into(), last.within as u8),
            false => Prefix::masked(
                Ipv4Addr::from_bits(last.key[1] as u32).into(),
                last.within as u8,
            ),
        }
        .expect("a prefix that was one"),
        within: (last.within >> 8) as usize,
    });
    config.routes.each(id, v6, after, |spot, route| {
        let takes = piece.passes(Place {
            at: id.into(),
            within: (spot.within as u64) << 8 | u64::from(spot.dst.len()),
            key: spot.dst.addr().halves(),
            ..Place::default()
        });
        if takes {
            show(piece, route);
        }
        takes
    });
}

/// The same of each table, from the one that `piece` is in.
fn routes_of_all(
    config: &Config,
    piece: &mut Piece,
    v6: bool,
    mut show: impl FnMut(&mut Piece, &Route),
) {
    for id in config.routes.ids(piece.last().at as u32) {
        if piece.is_over() {
            return;
        }
        routes_of(config, piece, id, v6, &mut show);
    }
}

/// `/proc/net/route`: the IPv4 routes of the main table but broadcast and
/// multicast ones.
pub fn route(net: &Net, _: &UserNs, piece: &mut Piece) {
    let config = net.config();
    let line = |out: &mut Lines, text: &str| {
        let _ = writeln!(out, "{text:<ROUTE_LINE$}");
    };
    if piece.is_first() {
        line(
            &mut piece.lines,
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
        );
    }
    routes_of(&config, piece, table::MAIN, false, |piece, route| {
        let IpAddr::V4(dst) = route.dst.addr() else {
            return;
        };
        if matches!(route.kind, RouteKind::Broadcast | RouteKind::Multicast) {
            return;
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
        line(&mut piece.lines, &text);
    });
}

/// `/proc/net/arp`: the IPv4 neighbors.
pub fn arp(net: &Net, _: &UserNs, piece: &mut Piece) {
    let config = net.config();
    if piece.is_first() {
        piece.lines.push(
            "IP address       HW type     Flags       HW address            Mask     Device\n",
        );
    }
    let list = |shard, from| Ok(neighbor::some(net, shard, from, Piece::MOST));
    let shards = (0..neighbor::SHARDS).enumerate();
    piece.by_key(shards, list, |piece, _, _, neighbor| {
        let IpAddr::V4(addr) = neighbor.key.addr else {
            return;
        };
        let Some(link) = config.link(neighbor.key.ifindex) else {
            return;
        };
        let flags = match neighbor.state {
            State::Incomplete | State::Failed => 0,
            _ => ATF_COM,
        };
        let mac = mac_text(neighbor.mac.unwrap_or_default());
        let _ = writeln!(
            piece.lines,
            "{:<16} 0x{:<10x}0x{:<10x}{:<17}     {:<8} {}",
            alloc::format!("{addr}"),
            link.interface.kind.hardware_type(),
            flags,
            mac,
            "*",
            link.interface.name.as_str(),
        );
    });
}

/// An IPv6 address as Linux's `%pi6` prints it: 32 hexadecimal digits.
fn hex6(out: &mut Lines, addr: Ipv6Addr) {
    for byte in addr.octets() {
        let _ = write!(out, "{byte:02x}");
    }
}

/// The interfaces, each a section of its own.
fn links(config: &Config) -> impl Iterator<Item = (usize, &Link)> {
    let links = config.links.iter();
    links.map(|link| (link.index() as usize, link))
}

/// The entries of `all` from a key on, in order, with those that have the
/// same key as one that has the users of all.
fn joined<K: Ord>(all: &mut Vec<(K, usize)>, from: Bound<K>) {
    all.retain(|(key, _)| (from.as_ref(), Bound::Unbounded).contains(key));
    all.sort_unstable();
    all.dedup_by(|(key, users), (before, sum)| {
        let is_same = key == before;
        if is_same {
            *sum += *users;
        }
        is_same
    });
}

/// `/proc/net/anycast6`: one membership per subnet, counted by address.
pub fn anycast6(net: &Net, _: &UserNs, piece: &mut Piece) {
    let config = net.config();
    let list = |link: &Link, from| {
        let mut users = Vec::new();
        let addresses = config.addresses_of(link.index());
        for addr in addresses.filter_map(|a| a.anycast(link)) {
            asked::grow(&mut users, 1)?;
            users.push((IpAddr::V6(addr), 1));
        }
        joined(&mut users, from);
        Ok(users)
    };
    piece.by_key(links(&config), list, |piece, link, addr, count| {
        let IpAddr::V6(addr) = addr else {
            return;
        };
        let out = &mut piece.lines;
        let name = link.interface.name.as_str();
        let _ = write!(out, "{:<4} {name:<15} ", link.index());
        hex6(out, addr);
        let _ = writeln!(out, " {count:5}");
    });
}

/// `/proc/net/if_inet6`: the IPv6 addresses.
pub fn if_inet6(net: &Net, _: &UserNs, piece: &mut Piece) {
    let config = net.config();
    let list = |_, from| {
        let rest = config.addresses.iter().skip(from).take(Piece::MOST);
        rest.map(Some).collect()
    };
    piece.sections(1, list, |piece, address| {
        let IpAddr::V6(addr) = address.addr else {
            return;
        };
        let Some(link) = config.link(address.ifindex) else {
            return;
        };
        // Linux's `IPV6_ADDR_*` scope bits, which differ from `ifa_scope`.
        let scope = match addr.segments()[0] {
            _ if addr.is_loopback() => 0x10,
            first if first & 0xffc0 == 0xfe80 => 0x20,
            first if first & 0xffc0 == 0xfec0 => 0x40,
            _ => 0,
        };
        let out = &mut piece.lines;
        hex6(out, addr);
        let _ = writeln!(
            out,
            " {:02x} {:02x} {:02x} {:02x} {:>8}",
            address.ifindex,
            address.prefix_len,
            scope,
            address.flags & 0xff,
            link.interface.name.as_str(),
        );
    });
}

/// `/proc/net/ipv6_route`: the IPv6 routes of every table.
pub fn ipv6_route(net: &Net, _: &UserNs, piece: &mut Piece) {
    let config = net.config();
    routes_of_all(&config, piece, true, |piece, route| {
        let IpAddr::V6(dst) = route.dst.addr() else {
            return;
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
        let out = &mut piece.lines;
        hex6(out, dst);
        let _ = write!(out, " {:02x} ", route.dst.len());
        hex6(out, Ipv6Addr::UNSPECIFIED);
        out.push(" 00 ");
        hex6(out, gateway);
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
    });
}

/// `/proc/net/rt_cache`, which has had no entries since Linux lost its route
/// cache.
pub fn rt_cache(_net: &Net, out: &mut Lines) {
    let header = "Iface\tDestination\tGateway \tFlags\t\tRefCnt\tUse\tMetric\tSource\t\tMTU\tWindow\tIRTT\tTOS\tHHRef\tHHUptod\tSpecDst";
    let _ = writeln!(out, "{header:<ROUTE_LINE$}");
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
pub fn fib_trie(net: &Net, _: &UserNs, piece: &mut Piece) {
    let config = net.config();
    let last = piece.last();
    // The table and the leaf that the last line was about.
    let mut table = last.at as u32;
    let mut leaf = IpAddr::V4(Ipv4Addr::from_bits(last.key[1] as u32));
    routes_of_all(&config, piece, false, |piece, route| {
        let out = &mut piece.lines;
        let addr = route.dst.addr();
        let is_new = table != route.table;
        if is_new {
            table = route.table;
            let (_, leaves) = count(&config, table);
            let title = table_title(table);
            let _ = writeln!(out, "{title}\n  +-- 0.0.0.0/0 0 0 {leaves}");
        }
        if is_new || leaf != addr {
            let _ = writeln!(out, "     |-- {addr}");
            leaf = addr;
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
        out.push("\n");
    });
}

/// How many IPv4 routes table `id` has, and to how many addresses.
fn count(config: &Config, id: u32) -> (usize, usize) {
    let (mut routes, mut leaves, mut last) = (0, 0, None);
    config.routes.each(id, false, None, |spot, _| {
        routes += 1;
        leaves += usize::from(last.replace(spot.dst.addr()) != Some(spot.dst.addr()));
        true
    });
    (routes, leaves)
}

/// `/proc/net/fib_triestat`
pub fn fib_triestat(net: &Net, _: &UserNs, piece: &mut Piece) {
    let config = net.config();
    let leaf = size_of::<Route>();
    if piece.is_first() {
        let _ = writeln!(
            piece.lines,
            "Basic info: size of leaf: {leaf} bytes, size of tnode: {leaf} bytes."
        );
    }
    for id in config.routes.ids(piece.from() as u32) {
        if !piece.takes(id.into()) {
            return;
        }
        let (routes, leaves) = count(&config, id);
        if routes == 0 {
            continue;
        }
        let _ = write!(
            piece.lines,
            "{}\n\tAver depth:     1.00\n\tMax depth:      1\n\tLeaves:         {leaves}\n\
             \tPrefixes:       {routes}\n\tInternal nodes: 1\n\tPointers: {leaves}\n\
             Null ptrs: 0\nTotal size: {}  kB\n",
            table_title(id),
            (routes * leaf).div_ceil(1024),
        );
    }
}

/// The multicast groups of `link` from one on whose packets this machine
/// takes, in order, and how many ask for each. `ENOMEM` if there is no memory
/// for the list.
pub(super) fn groups(
    net: &Net,
    config: &Config,
    link: &Link,
    from: Bound<IpAddr>,
) -> Result<Vec<(IpAddr, usize)>, Errno> {
    const ALL_SYSTEMS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);
    let mut all: Vec<(IpAddr, usize)> = Vec::new();
    let add = |all: &mut Vec<_>, group: IpAddr, users| {
        if (from, Bound::Unbounded).contains(&group) {
            asked::grow(all, 1)?;
            all.push((group, users));
        }
        Ok(())
    };
    if link.is_up() {
        add(&mut all, ALL_SYSTEMS.into(), 1)?;
    }
    if link.is_up() && !link.conf6.disabled() {
        add(&mut all, ndp::ALL_NODES.into(), 1)?;
        if link.conf6.get(V6::Forwarding) != 0 {
            add(&mut all, ndp::ALL_ROUTERS.into(), 1)?;
        }
        for address in config.addresses_of(link.index()) {
            if let IpAddr::V6(addr) = address.addr {
                for addr in [Some(addr), address.anycast(link)].into_iter().flatten() {
                    add(&mut all, ndp::solicited_node(addr).into(), 1)?;
                }
            }
        }
    }
    // Any number of addresses ask for a group once.
    all.sort_unstable();
    all.dedup();
    for (group, users) in net.inet.groups.list(link.index()) {
        add(&mut all, group, users)?;
    }
    joined(&mut all, from);
    Ok(all)
}

/// The multicast addresses that `link` takes, from one on, and how many ask
/// for each. Several IP groups can have the same one.
pub(super) fn hardware_groups(
    net: &Net,
    config: &Config,
    link: &Link,
    from: Bound<Mac>,
) -> Result<Vec<(Mac, usize)>, Errno> {
    let groups = groups(net, config, link, Bound::Unbounded)?;
    let mut all = asked::room(link.multicast.len() + groups.len())?;
    let own = link.multicast.iter();
    all.extend(own.map(|&(mac, users)| (mac, users as usize)));
    all.extend(groups.into_iter().map(|(group, _)| {
        let mac = match group {
            IpAddr::V4(group) => Mac::ipv4_multicast(group),
            IpAddr::V6(group) => Mac::ipv6_multicast(group),
        };
        (mac, 1)
    }));
    joined(&mut all, from);
    Ok(all)
}

/// `/proc/net/dev_mcast`: the hardware addresses of those groups.
pub fn dev_mcast(net: &Net, _: &UserNs, piece: &mut Piece) {
    let config = net.config();
    let list = |link: &Link, from| match link.interface.kind {
        Kind::Ethernet => hardware_groups(net, &config, link, from),
        _ => Ok(Vec::new()),
    };
    piece.by_key(links(&config), list, |piece, link, mac, users| {
        let out = &mut piece.lines;
        let name = link.interface.name.as_str();
        let is_global = u32::from(link.global_multicast.contains(&mac));
        let _ = write!(
            out,
            "{:<4} {name:<15} {users:<5} {is_global:<5} ",
            link.index()
        );
        for byte in mac.0 {
            let _ = write!(out, "{byte:02x}");
        }
        out.push("\n");
    });
}

/// `/proc/net/igmp`: the IPv4 groups of each interface.
pub fn igmp(net: &Net, _: &UserNs, piece: &mut Piece) {
    let config = net.config();
    if piece.is_first() {
        let header = "Idx\tDevice    : Count Querier\tGroup    Users Timer\tReporter\n";
        piece.lines.push(header);
    }
    // How many groups the line above those of an interface tells of.
    let count = Cell::new(None);
    let list = |link: &Link, from| {
        let mut groups = groups(net, &config, link, from)?;
        groups.retain(|(group, _)| group.is_ipv4());
        count.set((from == Bound::Unbounded).then_some(groups.len()));
        Ok(groups)
    };
    piece.by_key(links(&config), list, |piece, link, group, users| {
        let IpAddr::V4(group) = group else {
            return;
        };
        let out = &mut piece.lines;
        if let Some(count) = count.take() {
            let (index, name) = (link.index(), link.interface.name.as_str());
            let version = net.inet.groups.querier(index);
            let _ = writeln!(out, "{index}\t{name:<10}: {count:5}      V{version}");
        }
        let group = word(group);
        let _ = writeln!(out, "\t\t\t\t{group:08X} {users:5} 0:00000000\t\t0");
    });
}

/// `/proc/net/igmp6`: the IPv6 groups of each interface.
pub fn igmp6(net: &Net, _: &UserNs, piece: &mut Piece) {
    let config = net.config();
    let list = |link: &Link, from| {
        let mut groups = groups(net, &config, link, from)?;
        groups.retain(|(group, _)| group.is_ipv6());
        Ok(groups)
    };
    piece.by_key(links(&config), list, |piece, link, group, users| {
        let IpAddr::V6(group) = group else {
            return;
        };
        let out = &mut piece.lines;
        let name = link.interface.name.as_str();
        let _ = write!(out, "{:<4} {name:<15} ", link.index());
        hex6(out, group);
        let _ = writeln!(out, " {users:5} {:08X} 0", 4);
    });
}

/// `/proc/net/mcfilter`: the sources that sockets want or refuse.
pub fn mcfilter(net: &Net, _: &UserNs, piece: &mut Piece) {
    sources(net, false, piece)
}

/// `/proc/net/mcfilter6`
pub fn mcfilter6(net: &Net, _: &UserNs, piece: &mut Piece) {
    sources(net, true, piece)
}

fn sources(net: &Net, six: bool, piece: &mut Piece) {
    let config = net.config();
    if piece.is_first() {
        piece.lines.push(match six {
            true => "Idx Device                Multicast Address                   Source Address    INC    EXC\n",
            false => "Idx Device        MCA        SRC    INC    EXC\n",
        });
    }
    let address = |bits| IpAddr::from_halves([six.into(), bits]);
    let list = |link: &Link, from: Bound<[u128; 2]>| {
        let from = from.map(|at| at.map(address));
        let sources = &net.inet.groups;
        Ok(sources.sources(link.index(), six, from, Piece::MOST))
    };
    piece.by_key(
        links(&config),
        list,
        |piece, link, at, [exclude, include]| {
            let out = &mut piece.lines;
            let [group, source] = at.map(address);
            let name = link.interface.name.as_str();
            let _ = write!(out, "{:3} {name:>6.6}", link.index());
            for addr in [group, source] {
                out.push(" ");
                match addr {
                    IpAddr::V4(addr) => {
                        let _ = write!(out, "0x{:08x}", u32::from(addr));
                    }
                    IpAddr::V6(addr) => hex6(out, addr),
                }
            }
            let _ = writeln!(out, " {include:6} {exclude:6}");
        },
    );
}

/// One line per online CPU. Frames wait on one input queue and run there,
/// with no separate processing queue, receive steering or flow limiter.
pub fn softnet(_: &Net, out: &mut Lines) {
    for cpu in crate::percpu::all() {
        let [processed, dropped, squeezed, queued] = cpu.backlog.counts();
        let processed = processed.wrapping_add(crate::irq::count::local_packets(cpu.id));
        let _ = writeln!(out,
            "{processed:08x} {dropped:08x} {squeezed:08x} {0:08x} {0:08x} {0:08x} {0:08x} {0:08x} {0:08x} {0:08x} {0:08x} {queued:08x} {1:08x} {queued:08x} {0:08x}",
            0, cpu.id);
    }
}
