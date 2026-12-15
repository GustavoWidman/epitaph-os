//! The text of the `/proc/net` files about interfaces, routes and
//! neighbors, in Linux's formats, and of the forwarding switches in
//! `/proc/sys/net`, which read 0: Epitaph forwards nothing.

use alloc::string::String;
use core::{
    fmt::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use net::{
    neighbor::State,
    route::{protocol, table, Kind as RouteKind, Route},
};

use super::{config::Config, mac_text, neighbor};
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
    for route in config.routes.iter() {
        let IpAddr::V4(dst) = route.dst.addr() else {
            continue;
        };
        if route.table != table::MAIN
            || matches!(route.kind, RouteKind::Broadcast | RouteKind::Multicast)
        {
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
    for route in config.routes.iter() {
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
        let ends = |&(timed, until): &(Route, Option<_>)| timed == *route && until.is_some();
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

/// `/proc/sys/net/ipv4/ip_forward` and
/// `/proc/sys/net/ipv6/conf/all/forwarding`.
pub fn forwarding() -> String {
    String::from("0\n")
}
