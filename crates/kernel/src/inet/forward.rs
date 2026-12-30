//! What a router does: packets for other machines go on towards them, or
//! their senders hear why not.
//!
//! As on Linux, a packet is forwarded when the interface it came by has
//! `forwarding`, for IPv6 when the namespace has it, and when its source
//! makes sense there. The buffer it came in goes on to the next interface:
//! only the IP header and the one after it are written, and what that
//! interface cannot do for a super-segment or a checksum is done on the way
//! out.

use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use filter::context::{Hook, Meta};
use net::{
    conf::{V4, V6},
    icmp::Error,
    ip::{self, Datagram},
    route::{scope, Flow, Kind as RouteKind, NoRoute},
    wire::{ethernet::Mac, ipv6, ndp},
};

use super::{
    count_output, icmp, leave,
    netfilter::{queue::comes_to, Crossing, LetGo, Next},
    now,
    stats::Stat,
    Entrance, Queue,
};
use crate::{
    kprintln,
    namespace::Net,
    netdev::{
        self,
        config::{scope_of, Path},
        neighbor, Config, Count, Link, LOOPBACK,
    },
};

/// Whether `datagram` is one that no interface but `lo` ever gets from an
/// honest sender: from a group or from nobody, or from or to a loopback
/// address.
#[inline]
pub fn is_martian(config: &Config, link: &Link, datagram: &Datagram) -> bool {
    const IGMP: u8 = 2;
    let odd = match (datagram.src, datagram.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            // A host without an address yet asks everybody for one, and a
            // switch without one asks who is in which group.
            let to_all = match dst.octets() {
                [224, 0, 0, _] => true,
                _ => dst.is_broadcast() || dst.is_multicast() && datagram.protocol == IGMP,
            };
            src.is_broadcast() || src.is_multicast() || src.octets()[0] == 0 && !to_all
        }
        (IpAddr::V6(src), _) => {
            src.is_multicast() || src.is_unspecified() && datagram.protocol != ip::ICMPV6
        }
        _ => true,
    };
    let loopback = ip::is_loopback(datagram.src) || ip::is_loopback(datagram.dst);
    let odd = odd
        || loopback && (datagram.dst.is_ipv6() || !config.conf4.on(&link.conf4, V4::RouteLocalnet));
    if odd {
        log_martian(config, link, datagram);
    }
    odd
}

/// Drops a datagram whose source cannot be behind `link`.
pub fn martian(config: &Config, link: &Link, datagram: &Datagram) {
    log_martian(config, link, datagram);
    link.interface.count(Count::ReceiveDropped);
}

#[cold]
fn log_martian(config: &Config, link: &Link, datagram: &Datagram) {
    static LAST: crate::sync::IrqSpinLock<net::Instant> =
        crate::sync::IrqSpinLock::new(net::Instant(0));
    if datagram.dst.is_ipv6() || !config.conf4.on(&link.conf4, V4::LogMartians) {
        return;
    }
    {
        let mut last = LAST.lock();
        if now().since(*last) < Duration::from_secs(1) {
            return;
        }
        *last = now();
    }
    kprintln!(
        "Epitaph martian source {} from {}, on {}",
        datagram.dst,
        datagram.src,
        link.interface.name,
    );
}

/// Whether the source of a packet of `flow`, which came over `link` and goes
/// out `oif` unless it is for this machine, may be there: `rp_filter`, and
/// without it only that it is no address of this machine. As in Linux, the
/// route to the source counts without `rp_filter` too when the routes or
/// rules are not only those of the addresses, and for a packet that goes back
/// where it came from. IPv6 asks nothing.
pub fn valid_source(config: &Config, link: &Link, flow: &Flow, oif: Option<u32>) -> bool {
    const STRICT: i32 = 1;
    let Some(src) = flow.src else {
        return true;
    };
    if src.is_ipv6() || src.is_unspecified() {
        return true;
    }
    let shared = &config.conf4;
    let filter = shared.rp_filter(&link.conf4);
    let accepts_local = shared.on(&link.conf4, V4::AcceptLocal);
    let own = |addr| config.is_local(addr) && !accepts_local;
    let returns = oif == Some(link.index()) && shared.on(&link.conf4, V4::SendRedirects);
    if filter == 0 && !returns && (accepts_local || !config.routes.decide_sources()) {
        return !own(src);
    }
    let marked = shared.on(&link.conf4, V4::SrcValidMark);
    let back = Flow {
        src: Some(flow.dst),
        iif: oif.unwrap_or(LOOPBACK),
        mark: if marked { flow.mark } else { 0 },
        tos: flow.tos,
        ..Flow::to(src)
    };
    match config.find(&back).map(|found| found.route) {
        Ok(route) if route.kind == RouteKind::Unicast => {
            filter != STRICT || route.passes(link.index())
        }
        Ok(route) if route.kind == RouteKind::Local => accepts_local,
        Ok(_) => false,
        Err(_) => filter == 0,
    }
}

/// Whether packets that came over `link` may go on to other machines.
pub fn forwards(config: &Config, link: &Link, v6: bool) -> bool {
    if v6 {
        config.conf6.all.get(V6::Forwarding) != 0
    } else {
        link.conf4.forwards()
    }
}

/// `datagram` came over `link` and has no route: its sender hears of it from
/// a router, and nothing from a host.
#[cold]
pub fn unroutable(
    config: &Config,
    link: &Link,
    datagram: &Datagram,
    error: NoRoute,
    out: &mut Queue,
) {
    link.interface.count(Count::ReceiveDropped);
    let v6 = datagram.dst.is_ipv6();
    let stats = &out.net.inet.stats;
    if !forwards(config, link, v6) {
        return stats.count(v6, Stat::InAddressErrors);
    }
    let unknown = matches!(error, NoRoute::Network);
    stats.count(
        v6,
        if unknown {
            Stat::InNoRoutes
        } else {
            Stat::InAddressErrors
        },
    );
    let error = match error {
        NoRoute::Network => Error::NoRoute,
        NoRoute::Host if v6 => Error::NoRoute,
        NoRoute::Host => Error::Host,
        NoRoute::Prohibited => Error::Prohibited,
        NoRoute::Blackhole => return,
    };
    icmp::error(datagram, error, link.index(), out);
}

/// How a packet goes on to another machine.
#[derive(Clone, Copy)]
pub struct Onward {
    path: Path,
    /// What the sender hears when the packet is too big after all.
    mtu: usize,
    /// How short its fragments have to be if it is of IPv6, zero for none.
    cuts6: usize,
}

/// Sends `datagram`, which came through `entrance` for another machine, on
/// along the route of `flow`.
pub fn forward(
    config: &Config,
    entrance: &Entrance,
    mut datagram: Datagram,
    flow: &Flow,
    meta: &mut Meta,
    out: &mut Queue,
) {
    let link = entrance.link;
    let dropped = || link.interface.count(Count::ReceiveDropped);
    let v6 = datagram.dst.is_ipv6();
    let stats = &out.net.inet.stats;
    if !forwards(config, link, v6) {
        stats.count(v6, Stat::InAddressErrors);
        return dropped();
    }
    let path = match config.path(flow) {
        // Back in through `lo` it would only come here again.
        Ok(path) if path.kind == RouteKind::Unicast && path.oif != LOOPBACK => path,
        _ => return dropped(),
    };
    if !valid_source(config, link, flow, Some(path.oif)) {
        return martian(config, link, &datagram);
    }
    let index = link.index();
    if v6 && !in_scope(&datagram, index, path.oif, out) || !v6 && has_source_route(&datagram) {
        return dropped();
    }
    if datagram.ttl <= 1 {
        stats.count(v6, Stat::InHeaderErrors);
        dropped();
        return icmp::error(&datagram, Error::HopLimit, index, out);
    }
    // What is bigger than a link takes is cut if it may be. One of IPv6 that
    // was put together for the rules goes on in fragments as long as those
    // it came in, and the link has to take these.
    let (size, mtu, cuts6) = match (v6, datagram.longest) {
        (false, _) => (ip::packet_size(&datagram.packet), path.mtu, 0),
        (true, longest) => (
            match longest {
                0 => ip::packet_size(&datagram.packet),
                _ => longest,
            },
            path.mtu.max(ipv6::MIN_MTU),
            match longest {
                0 => 0,
                _ => longest.max(ipv6::MIN_MTU),
            },
        ),
    };
    if size > mtu && datagram.dont_fragment {
        stats.count(v6, Stat::InTooBig);
        stats.count(v6, Stat::FragmentationFailed);
        dropped();
        return icmp::error(&datagram, Error::TooBig(mtu), index, out);
    }
    if path.oif == index {
        redirect(config, link, &datagram, flow, &path, out);
    }
    ip::decrement_ttl(&mut datagram);
    let onward = Onward { path, mtu, cuts6 };
    go_on(config, entrance, datagram, onward, meta, None, out);
}

/// Takes a packet that this machine forwards through the hooks, or through what
/// is left of them once a program `let_go` of it, and out.
#[inline]
pub fn go_on(
    config: &Config,
    entrance: &Entrance,
    mut datagram: Datagram,
    onward: Onward,
    meta: &mut Meta,
    mut let_go: Option<LetGo>,
    out: &mut Queue,
) {
    let v6 = datagram.dst.is_ipv6();
    let Onward { path, mtu, cuts6 } = onward;
    for hook in [Hook::Forward, Hook::Postrouting] {
        if !comes_to(hook, &let_go) || let_go.is_none() && !out.is_filtered(hook, v6) {
            continue;
        }
        let crossing = Crossing {
            oif: config.link(path.oif),
            ..Crossing::arriving(hook, entrance.link, entrance.ethernet)
        };
        let (let_go, next) = (let_go.take(), || Next::Forward(onward));
        let passage = out.pass(config, crossing, &mut datagram, meta, let_go, &next);
        if !passage.goes_on() {
            return;
        }
    }
    let stats = &out.net.inet.stats;
    datagram.packet.transmit.priority = meta.priority;
    let Datagram { dst, packet, .. } = &mut datagram;
    stats.count(v6, Stat::OutForwarded);
    if leave(config, &path, *dst, packet, cuts6, meta, out).is_err() {
        // The rules made it longer, or its headers leave no room for data.
        if let Ok(datagram) = ip::parse(datagram.packet) {
            icmp::error(&datagram, Error::TooBig(mtu), entrance.link.index(), out);
        }
    }
}

/// Whether an IPv4 packet says which routers it is to pass, which none here
/// does for it.
fn has_source_route(datagram: &Datagram) -> bool {
    const END: u8 = 0;
    const NOP: u8 = 1;
    const LOOSE: u8 = 131;
    const STRICT: u8 = 137;
    let front = datagram.packet.front();
    let mut options = &front[net::wire::ipv4::HEADER.min(datagram.upper)..datagram.upper];
    loop {
        match options {
            [] | [END, ..] => return false,
            [NOP, rest @ ..] => options = rest,
            [LOOSE | STRICT, ..] => return true,
            [_, length, ..] if *length >= 2 && usize::from(*length) <= options.len() => {
                options = &options[usize::from(*length)..];
            }
            _ => return false,
        }
    }
}

/// Whether the addresses of an IPv6 packet, which came over the link `index`,
/// mean anything on the link `oif`.
fn in_scope(datagram: &Datagram, index: u32, oif: u32, out: &mut Queue) -> bool {
    if datagram.src.is_unspecified() || scope_of(datagram.dst) == scope::LINK {
        return false;
    }
    if scope_of(datagram.src) == scope::LINK && oif != index {
        icmp::error(datagram, Error::BeyondScope, index, out);
        return false;
    }
    true
}

/// `datagram` goes out where it came in: tells its sender of the router, or
/// the machine itself, that it reaches without this one.
fn redirect(
    config: &Config,
    link: &Link,
    datagram: &Datagram,
    flow: &Flow,
    path: &Path,
    out: &mut Queue,
) {
    let next = path.gateway.unwrap_or(datagram.dst);
    // The sender is a neighbor, not a machine behind one.
    let back = Flow {
        iif: link.index(),
        tos: flow.tos,
        ..Flow::to(datagram.src)
    };
    let neighbor = config
        .find(&back)
        .is_ok_and(|found| found.hop.gateway.is_none() && found.hop.oif == link.index());
    if !neighbor {
        return;
    }
    let hash = super::peer_hash(datagram.src);
    match (datagram.src, next) {
        (IpAddr::V4(src), IpAddr::V4(gateway)) => {
            let shared = config.conf4.on(&link.conf4, V4::SharedMedia)
                || on_one_subnet(config, link, src, gateway);
            if !config.conf4.on(&link.conf4, V4::SendRedirects) || !shared {
                return;
            }
            if out.net.inet.limiter.lock().redirect(now(), hash) {
                icmp::error(datagram, Error::Redirect(gateway), link.index(), out);
            }
        }
        (IpAddr::V6(src), IpAddr::V6(target)) => redirect_v6(config, link, datagram, src, target),
        _ => {}
    }
}

fn on_one_subnet(config: &Config, link: &Link, one: Ipv4Addr, other: Ipv4Addr) -> bool {
    config.addresses_of(link.index()).any(|address| {
        let prefix = address.prefix();
        prefix.contains(one.into()) && prefix.contains(other.into())
    })
}

/// The Neighbor Discovery message for that, one a second at most to each
/// sender.
fn redirect_v6(config: &Config, link: &Link, datagram: &Datagram, src: Ipv6Addr, target: Ipv6Addr) {
    let net = &link.interface.net;
    let local = config
        .addresses_of(link.index())
        .find(|a| scope_of(a.addr) == scope::LINK);
    let (
        Some(&netdev::Address {
            addr: IpAddr::V6(local),
            ..
        }),
        IpAddr::V6(dst),
    ) = (local, datagram.dst)
    else {
        return;
    };
    if scope_of(target.into()) != scope::LINK && target != dst {
        return;
    }
    let hash = super::peer_hash(src.into());
    let allowed = net
        .inet
        .limiter
        .lock()
        .allow(now(), hash, Duration::from_secs(1));
    if !allowed {
        return;
    }
    let mac: Option<Mac> = neighbor::known(net, link.index(), target.into());
    let quote = datagram.packet.to_wire();
    let mut packet = ndp::redirect(local, src, target, dst, mac, &quote);
    count_output(net, &packet);
    if let Some(mac) = neighbor::resolve(&link.interface, src.into(), &mut packet, 0) {
        netdev::ethernet::send(&link.interface, mac, packet);
    }
}

/// A packet that waited for a neighbor which never answered: its sender, on
/// this machine or not, hears that the host is not there.
pub fn no_neighbor(net: &Net, packet: net::Packet) {
    let Ok(datagram) = ip::parse(packet) else {
        return;
    };
    let mut out = Queue::new(net);
    icmp::error(&datagram, Error::Host, 0, &mut out);
    out.flush();
}
