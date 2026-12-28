//! The requests about routes.

use alloc::{sync::Arc, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use abi::Errno;
use net::{
    netlink::{
        flags as nlm, kind, next_hops, rta, AttributeWriter, Attributes, Header, Message,
        RouteBody, Writer,
    },
    nexthop::Leads,
    route::{
        protocol, rtax, scope, table, Flow, Hop, Insert, Kind, Metrics, Preference, Prefix, Route,
        Selector,
    },
    Instant,
};

use super::request::{
    check_filter, family_of, is_v6, lists, parse, parse_filter, refuse, unsupported, width, with,
    Answer, Dump, Result,
};
use crate::{
    inet,
    namespace::Net,
    netdev::{
        config::{scope_of, Config, Origin, Path},
        LOOPBACK,
    },
};

/// `RT_TABLE_UNSPEC`, which means the main table, and `RT_TABLE_COMPAT`,
/// which stands for a table past 255 that `RTA_TABLE` names.
const TABLE_UNSPEC: u32 = 0;
const TABLE_COMPAT: u8 = 252;

/// `RTM_F_CLONED`: of the route cache, which is empty, and of the answer to
/// a lookup. `RTM_F_LOOKUP_TABLE`: name the table the route is in.
/// `RTM_F_FIB_MATCH`: answer with the route itself.
const CLONED: u32 = 0x200;
const PREFIX: u32 = 0x800;
const LOOKUP_TABLE: u32 = 0x1000;
const FIB_MATCH: u32 = 0x2000;
/// `RTNH_F_*`: the hop's link is down, the gateway is on the link whatever
/// the routes say, and the link has no carrier.
const DEAD: u32 = 1;
const ON_LINK: u32 = 4;
const LINK_DOWN: u32 = 16;

/// `IP6_RT_PRIO_USER`: the metric of an IPv6 route that names none.
const V6_METRIC: u32 = 1024;
/// The ticks a second has in `struct rta_cacheinfo`.
const USER_HZ: u64 = 100;

/// The table's number as `rtm_table` holds it.
fn table_byte(table: u32) -> u8 {
    u8::try_from(table).unwrap_or(TABLE_COMPAT)
}

/// The flags of `hop` as a route shows them.
fn hop_flags(config: &Config, hop: &Hop) -> u32 {
    let mut flags = if hop.onlink { ON_LINK } else { 0 };
    if let Some(link) = config.link(hop.oif) {
        if !link.is_up() {
            flags |= DEAD | LINK_DOWN;
        } else if !link.interface.carrier() {
            flags |= LINK_DOWN;
        }
    }
    flags
}

/// The gateway of a route of family `v6`.
fn gateway(out: &mut AttributeWriter, v6: bool, gateway: Option<IpAddr>) {
    match gateway {
        Some(gateway) if gateway.is_ipv6() == v6 => out.ip(rta::GATEWAY, gateway),
        Some(gateway) => out.via(rta::VIA, gateway),
        None => {}
    }
}

fn metrics(out: &mut AttributeWriter, metrics: &Metrics) {
    if metrics.iter().all(|&metric| metric == 0) {
        return;
    }
    out.nested(rta::METRICS, |out| {
        for (kind, &metric) in metrics.iter().enumerate() {
            if metric != 0 {
                out.u32(kind as u16, metric);
            }
        }
    });
}

pub(super) fn message(writer: &mut Writer, header: Header, config: &Config, route: &Route) -> bool {
    let v6 = route.dst.addr().is_ipv6();
    let several = route.several();
    let body = RouteBody {
        family: family_of(route.dst.addr()),
        dst_len: route.dst.len(),
        src_len: 0,
        tos: route.tos,
        table: table_byte(route.table),
        protocol: route.protocol,
        scope: if v6 { scope::UNIVERSE } else { route.scope },
        kind: match route.is_blackhole() {
            true => Kind::Blackhole.rtm(),
            false => route.kind.rtm(),
        },
        flags: if several.is_empty() {
            hop_flags(config, &route.first_hop())
        } else {
            0
        },
    };
    let ends = config.end_of(route);
    writer.message(header, &body, |out| {
        out.u32(rta::TABLE, route.table);
        if !route.dst.is_empty() {
            out.ip(rta::DST, route.dst.addr());
        }
        if route.metric != 0 || v6 {
            out.u32(rta::PRIORITY, route.metric);
        }
        if let Some(source) = route.prefsrc {
            out.ip(rta::PREFSRC, source);
        }
        metrics(out, route.metrics());
        if route.nexthop() != 0 {
            out.u32(rta::NH_ID, route.nexthop());
        }
        if several.is_empty() {
            gateway(out, v6, route.gateway);
            if route.oif != 0 {
                out.u32(rta::OIF, route.oif);
            }
        } else {
            out.nested(rta::MULTIPATH, |out| {
                for hop in several {
                    let flags = hop_flags(config, hop) as u8;
                    let weight = hop.weight.saturating_sub(1).min(255) as u8;
                    out.next_hop(flags, weight, hop.oif, |out| gateway(out, v6, hop.gateway));
                }
            });
        }
        if v6 {
            cacheinfo(out, ends, failure(route.kind));
            out.u8(rta::PREF, route.preference().value());
        }
    })
}

/// `struct rta_cacheinfo`: when the route ends, zero for never, and the
/// error it gives.
fn cacheinfo(out: &mut AttributeWriter, ends: Option<Instant>, error: Option<Errno>) {
    let ticks = ends.map_or(0, |at| {
        at.since(inet::now()).as_millis() as u64 * USER_HZ / 1000
    });
    let error = error.map_or(0, |error| -(error as i32));
    out.words(
        rta::CACHEINFO,
        &[0, 0, ticks as u32, error as u32, 0, 0, 0, 0],
    );
}

/// The error packets get from a route that takes none.
fn failure(kind: Kind) -> Option<Errno> {
    match kind {
        Kind::Blackhole => Some(Errno::EINVAL),
        Kind::Unreachable => Some(Errno::EHOSTUNREACH),
        Kind::Prohibit => Some(Errno::EACCES),
        Kind::Throw => Some(Errno::EAGAIN),
        _ => None,
    }
}

pub(super) fn dump(
    net: &Net,
    strict: bool,
    family: u8,
    request: &Message,
    mut header: Header,
) -> Result<Dump> {
    let (body, attributes) = parse_filter::<RouteBody>(request, strict)?;
    check_filter(&attributes, &[rta::TABLE, rta::OIF], strict)?;
    let config = net.config();
    let mut table = 0;
    let mut oif = 0;
    if strict {
        if (body.dst_len, body.src_len, body.tos) != (0, 0, 0) {
            return refuse(
                Errno::EINVAL,
                "Invalid values in header for FIB dump request",
            );
        }
        if body.flags & !(CLONED | PREFIX) != 0 {
            return refuse(Errno::EINVAL, "Invalid flags for FIB dump request");
        }
        table = attributes.u32(rta::TABLE)?.unwrap_or(body.table.into());
        oif = attributes.u32(rta::OIF)?.unwrap_or(0);
        if oif != 0 {
            config.link(oif).ok_or(Errno::ENODEV)?;
        }
        let boot = [table::LOCAL, table::MAIN, table::DEFAULT, 0].contains(&table);
        if !boot && !config.routes.has_table(table) {
            let why = match is_v6(family) {
                Ok(false) => Some("ipv4: FIB table does not exist"),
                Ok(true) => Some("ipv6: FIB table does not exist"),
                Err(_) => None,
            };
            if let Some(why) = why {
                return refuse(Errno::ENOENT, why);
            }
        }
        if table != 0 || oif != 0 || body.protocol != 0 || body.kind != 0 {
            header.flags |= nlm::DUMP_FILTERED;
        }
    }
    let filtered = header.flags & nlm::DUMP_FILTERED != 0;
    let wanted = move |route: &Route| {
        lists(family, route.dst.addr())
            && body.flags & CLONED == 0
            && (!filtered
                || (table == 0 || table == route.table)
                    && (oif == 0 || route.passes(oif))
                    && (body.protocol == 0 || body.protocol == route.protocol)
                    && (body.kind == 0 || body.kind == route.kind.rtm()))
    };
    // The family, the table and the last route that was written.
    let mut last = (false, 0, None);
    let fill = move |net: &Net, writer: &mut Writer, header: Header| {
        let config = net.config();
        let header = with(header, kind::NEW_ROUTE);
        for v6 in [false, true] {
            if last.0 && !v6 {
                continue;
            }
            if v6 != last.0 {
                last = (v6, 0, None);
            }
            for id in config.routes.ids(last.1) {
                if id != last.1 {
                    last = (v6, id, None);
                }
                let all = config.routes.each(id, v6, last.2, |spot, route| {
                    let fits = !wanted(route) || message(writer, header, &config, route);
                    if fits {
                        last.2 = Some(spot);
                    }
                    fits
                });
                if !all {
                    return false;
                }
            }
        }
        true
    };
    Ok(Dump::streaming(header, fill))
}

/// What a request about a route says.
struct Request {
    body: RouteBody,
    v6: bool,
    table: u32,
    dst: Prefix,
    /// One at least, with nothing in it when the request names none.
    hops: Vec<Hop>,
    /// The gateway and interface outside of any list of hops.
    first: (Option<IpAddr>, Option<u32>),
    /// The request has a list of hops.
    of_hops: bool,
    /// The nexthop object it names in place of hops, zero for none.
    nexthop: u32,
    prefsrc: Option<IpAddr>,
    metric: u32,
    metrics: Metrics,
    preference: Preference,
    /// The seconds until the route ends.
    expires: Option<u32>,
}

/// The gateway a route of family `v6`, or a hop of one, names.
fn parse_gateway(attributes: &Attributes, v6: bool) -> Result<Option<IpAddr>> {
    let plain = attributes.ip(rta::GATEWAY, v6)?;
    if attributes.get(rta::VIA).is_none() {
        return Ok(plain.filter(|gateway| !gateway.is_unspecified()));
    }
    if v6 {
        return refuse(Errno::EINVAL, "IPv6 does not support RTA_VIA attribute");
    }
    if plain.is_some() {
        let why = "Nexthop configuration can not contain both GATEWAY and VIA";
        return refuse(Errno::EINVAL, why);
    }
    match attributes.via(rta::VIA) {
        Ok(via) => Ok(via),
        Err(_) => refuse(Errno::EINVAL, "Invalid RTA_VIA attribute"),
    }
}

/// `RTA_METRICS`, each within what Linux allows it.
fn parse_metrics(attributes: &Attributes) -> Result<Metrics> {
    const HOP_LIMIT: usize = 10;
    const FEATURES: usize = 12;
    let mut metrics = Metrics::default();
    for (kind, value) in attributes
        .nested(rta::METRICS)
        .iter()
        .flat_map(Attributes::iter)
    {
        let kind = usize::from(kind);
        if kind == 0 {
            continue;
        }
        if kind > rtax::MAX {
            return refuse(Errno::EINVAL, "Invalid metric type");
        }
        if kind == rtax::CC_ALGO {
            return refuse(Errno::EINVAL, "Unknown tcp congestion algorithm");
        }
        let Some(value) = value.first_chunk() else {
            return refuse(Errno::EINVAL, "Invalid attribute in metrics");
        };
        let value = u32::from_ne_bytes(*value);
        metrics[kind] = match kind {
            rtax::ADVMSS => value.min(65535 - 40),
            rtax::MTU => value.min(65535 - 15),
            HOP_LIMIT => value.min(255),
            FEATURES if value > 0xf => {
                return refuse(Errno::EINVAL, "Unknown flag set in feature mask in metrics");
            }
            _ => value,
        };
    }
    Ok(metrics)
}

impl Request {
    fn parse(message: &Message) -> Result<Request> {
        let (body, attributes) = parse::<RouteBody>(message)?;
        let v6 = is_v6(body.family)?;
        unsupported(&attributes, &[rta::ENCAP])?;
        let nexthop = attributes.u32(rta::NH_ID)?.unwrap_or(0);
        let hop = [rta::OIF, rta::GATEWAY, rta::VIA, rta::MULTIPATH];
        if nexthop != 0 && hop.iter().any(|&kind| attributes.get(kind).is_some()) {
            let why = "Nexthop specification and nexthop id are mutually exclusive";
            return refuse(Errno::EINVAL, why);
        }
        if body.src_len != 0 {
            let why = "Specifying source address requires IPV6_SUBTREES to be enabled";
            return refuse(Errno::EINVAL, why);
        }
        if body.tos & 0x3 != 0 || v6 && body.tos != 0 {
            let why = "Invalid dsfield (tos): ECN bits must be 0";
            return refuse(Errno::EINVAL, why);
        }
        if body.dst_len > width(v6) {
            return refuse(Errno::EINVAL, "Invalid prefix length");
        }
        let any = if v6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let addr = attributes.ip(rta::DST, v6)?.unwrap_or(any);
        // Linux refuses host bits in an IPv4 prefix and clears them in an
        // IPv6 one.
        let dst = if v6 {
            Prefix::masked(addr, body.dst_len)
        } else {
            Prefix::new(addr, body.dst_len)
        };
        let Some(dst) = dst else {
            return refuse(Errno::EINVAL, "Invalid prefix for given prefix length");
        };
        let onlink = body.flags & ON_LINK != 0;
        let first = (parse_gateway(&attributes, v6)?, attributes.u32(rta::OIF)?);
        let mut hops = Vec::new();
        if let Some(several) = attributes.get(rta::MULTIPATH) {
            let Some(several) = next_hops(several) else {
                let why = "Invalid nexthop configuration - extra data after nexthops";
                return refuse(Errno::EINVAL, why);
            };
            // What the request itself names holds for each hop of an IPv6
            // route that names none.
            let named = match v6 {
                true => first,
                false => (None, None),
            };
            for hop in several {
                if u32::from(hop.flags) & (DEAD | LINK_DOWN) != 0 {
                    let why = "Invalid flags for nexthop - can not contain DEAD or LINKDOWN";
                    return refuse(Errno::EINVAL, why);
                }
                unsupported(&hop.attributes, &[rta::ENCAP])?;
                hops.push(Hop {
                    gateway: parse_gateway(&hop.attributes, v6)?.or(named.0),
                    oif: match u32::try_from(hop.index) {
                        Ok(index) if index != 0 => index,
                        _ => named.1.unwrap_or(0),
                    },
                    onlink: u32::from(hop.flags) & ON_LINK != 0 || v6 && onlink,
                    weight: u16::from(hop.hops) + 1,
                });
            }
        } else {
            hops.push(Hop {
                gateway: first.0,
                oif: first.1.unwrap_or(0),
                onlink,
                weight: 1,
            });
        }
        let table = attributes.u32(rta::TABLE)?.unwrap_or(body.table.into());
        let prefsrc = attributes.ip(rta::PREFSRC, v6)?;
        Ok(Request {
            body,
            v6,
            table: match table {
                TABLE_UNSPEC => table::MAIN,
                table => table,
            },
            dst,
            first,
            of_hops: attributes.get(rta::MULTIPATH).is_some(),
            hops,
            nexthop,
            prefsrc: prefsrc.filter(|source| !source.is_unspecified()),
            metric: attributes.u32(rta::PRIORITY)?.unwrap_or(0),
            metrics: parse_metrics(&attributes)?,
            preference: Preference::from_value(attributes.u8(rta::PREF)?.unwrap_or(0)),
            expires: attributes.u32(rta::EXPIRES)?.filter(|&after| after != 0),
        })
    }

    /// The route to add, with its interfaces and gateways checked against
    /// `config`.
    fn route(&self, config: &Config) -> Result<Route> {
        let kind = match (self.body.kind, self.v6) {
            (0, true) => Kind::Unicast,
            (kind, _) => match Kind::from_rtm(kind) {
                Some(kind) => kind,
                None => return refuse(Errno::EINVAL, "Invalid route type"),
            },
        };
        let mut route = Route {
            tos: self.body.tos,
            prefsrc: self.prefsrc,
            metric: self.metric,
            protocol: self.body.protocol,
            scope: self.body.scope,
            ..Route::new(self.table, self.dst, kind)
        };
        if self.v6 {
            route.scope = scope::UNIVERSE;
            if route.metric == 0 {
                route.metric = V6_METRIC;
            }
            if route.protocol == 0 {
                route.protocol = protocol::BOOT;
            }
            route.set_preference(self.preference);
        } else {
            let least = match kind {
                Kind::Local => scope::HOST,
                Kind::Broadcast | Kind::Anycast => scope::LINK,
                _ => scope::UNIVERSE,
            };
            if route.scope < least || route.scope > scope::HOST {
                return refuse(Errno::EINVAL, "Invalid scope");
            }
            if self.body.flags & (DEAD | LINK_DOWN) != 0 {
                let why = "Invalid rtm_flags - can not contain DEAD or LINKDOWN";
                return refuse(Errno::EINVAL, why);
            }
            self.check_first()?;
        }
        if failure(kind).is_some() {
            // IPv6 forgets what else the request says.
            let named = |hop: &Hop| hop.gateway.is_some() || hop.oif != 0;
            if !self.v6 && self.hops.iter().any(named) {
                let why = "Route with no device can not have nexthop device or gateway specified";
                return refuse(Errno::EINVAL, why);
            }
            if self.nexthop != 0 {
                leads(config, self.nexthop)?;
            }
        } else if self.nexthop != 0 {
            let leads = leads(config, self.nexthop)?;
            super::nexthop::suits(config, self.nexthop, self.v6, route.scope)?;
            route.follow(self.nexthop, leads, LOOPBACK);
        } else {
            if self.v6 && self.of_hops && self.hops.iter().any(|hop| hop.gateway.is_none()) {
                let why = "Device only routes can not be added for IPv6 using the multipath API.";
                return refuse(Errno::EINVAL, why);
            }
            let mut hops = self.hops.clone();
            for hop in &mut hops {
                if self.v6 {
                    check_v6(config, self.table, hop)?;
                } else {
                    check_v4(config, self.table, route.scope, hop)?;
                }
            }
            route.set_hops(&hops);
        }
        route.set_metrics(self.metrics);
        // The address that a local route makes is not there yet.
        let is_new = |source| !self.v6 && kind == Kind::Local && source == route.dst.addr();
        let own = |source| config.is_local(source) || is_new(source);
        if route.prefsrc.is_some_and(|source| !own(source)) {
            return refuse(Errno::EINVAL, "Invalid prefsrc address");
        }
        Ok(route)
    }

    /// Fails unless the first in a list of hops is what the request names
    /// besides, and for more than one to this machine.
    fn check_first(&self) -> Result<()> {
        let (gateway, oif) = self.first;
        let first = self.hops[0];
        if oif.is_some_and(|oif| oif != 0 && oif != first.oif) {
            let why = "Nexthop device index does not match RTA_OIF";
            return refuse(Errno::EINVAL, why);
        }
        if gateway.is_some() && gateway != first.gateway {
            let why = "Nexthop gateway does not match RTA_GATEWAY or RTA_VIA";
            return refuse(Errno::EINVAL, why);
        }
        if self.body.scope == scope::HOST && self.hops.len() > 1 {
            let why = "Route with host scope can not have multiple nexthops";
            return refuse(Errno::EINVAL, why);
        }
        Ok(())
    }
}

/// Where nexthop object `id` leads a route.
fn leads(config: &Config, id: u32) -> Result<&Leads> {
    match config.nexthops.leads(id) {
        Some(leads) => Ok(leads),
        None => refuse(Errno::EINVAL, "Nexthop id does not exist"),
    }
}

/// `fib_check_nh`.
pub(super) fn check_v4(config: &Config, table: u32, scope: u8, hop: &mut Hop) -> Result<()> {
    if scope == scope::HOST {
        if hop.gateway.is_some() {
            let why = "Route with host scope can not have a gateway";
            return refuse(Errno::EINVAL, why);
        }
        if config.link(hop.oif).is_none() {
            return refuse(Errno::ENODEV, "Device for nexthop does not exist");
        }
        return Ok(());
    }
    if let Some(gateway) = hop.gateway {
        if scope >= scope::LINK {
            return refuse(Errno::EINVAL, "Nexthop has invalid scope");
        }
        if hop.onlink {
            up(config, hop.oif)?;
            let zero = |v4: Ipv4Addr| v4.is_broadcast() || v4.octets()[0] == 0;
            let is_odd = matches!(gateway, IpAddr::V4(v4) if zero(v4)) || gateway.is_multicast();
            if is_odd || config.routes.local(gateway, None).is_some() {
                return refuse(Errno::EINVAL, "Nexthop has invalid gateway");
            }
        } else {
            match next_hop(config, table, gateway, hop.oif) {
                Some(oif) => hop.oif = oif,
                None => return refuse(Errno::ENETUNREACH, "Nexthop has invalid gateway"),
            }
        }
    } else if hop.onlink {
        let why = "Invalid flags for nexthop - PERVASIVE and ONLINK can not be set";
        return refuse(Errno::EINVAL, why);
    }
    up(config, hop.oif)
}

/// `fib6_nh_init`.
pub(super) fn check_v6(config: &Config, table: u32, hop: &mut Hop) -> Result<()> {
    if let Some(gateway) = hop.gateway {
        // Every link may have the same link-local address, and has all of
        // them whatever the routes say.
        let of_link = scope_of(gateway) == scope::LINK;
        let on = of_link.then_some(hop.oif);
        if config.routes.local(gateway, on) == Some(Kind::Local) {
            return refuse(Errno::EINVAL, "Gateway can not be a local address");
        }
        if gateway.is_multicast() || hop.oif == LOOPBACK {
            return refuse(Errno::EINVAL, "Invalid gateway address");
        }
        if of_link && hop.oif == 0 {
            return refuse(Errno::EINVAL, "Egress device not specified");
        }
        if !hop.onlink && !of_link {
            match next_hop(config, table, gateway, hop.oif) {
                Some(oif) => hop.oif = oif,
                None => return refuse(Errno::EHOSTUNREACH, "Nexthop has invalid gateway"),
            }
        }
    }
    if config
        .link(hop.oif)
        .is_some_and(|link| link.conf6.disabled())
    {
        return refuse(Errno::EACCES, "IPv6 is disabled on nexthop device");
    }
    up(config, hop.oif)
}

/// The interface `gateway` is on, for a route of `table`, which must be
/// `oif` unless that is zero.
fn next_hop(config: &Config, table: u32, gateway: IpAddr, oif: u32) -> Option<u32> {
    let found = config.routes.on_link(table, gateway, oif)?;
    Some(found.hop.oif)
}

/// Fails unless interface `index` is there and up.
fn up(config: &Config, index: u32) -> Result<()> {
    match config.link(index) {
        Some(link) if link.is_up() => Ok(()),
        Some(_) => refuse(Errno::ENETDOWN, "Device for nexthop is not up"),
        None => refuse(Errno::ENODEV, "Device for nexthop does not exist"),
    }
}

pub(super) fn add(net: &Net, message: &Message, origin: Origin) -> Result<()> {
    let request = Request::parse(message)?;
    let flags = message.header.flags;
    let replace = flags & nlm::REPLACE != 0;
    let insert = Insert {
        // Old programs add IPv6 routes without saying so.
        create: flags & nlm::CREATE != 0 || (request.v6 && !replace),
        exclusive: flags & nlm::EXCL != 0,
        replace,
        append: flags & nlm::APPEND != 0,
    };
    net.change_from(Some(origin), |draft| {
        let route = request.route(draft.config())?;
        draft.add_route(route.clone(), insert)?;
        if request.v6 {
            draft.set_route_end(route, request.expires, inet::now());
        }
        Ok(())
    })
}

/// `RTM_DELROUTE`: the first route with all that the request names, or each
/// of the hops that it lists of an IPv6 route.
pub(super) fn delete(net: &Net, message: &Message, origin: Origin) -> Result<()> {
    let request = Request::parse(message)?;
    let body = request.body;
    let mut selector = Selector::new(request.table, request.dst);
    selector.tos = body.tos;
    selector.nexthop = (request.nexthop != 0).then_some(request.nexthop);
    let mut each: &[Hop] = &request.hops[1..];
    if !request.v6 && !each.is_empty() {
        selector.hops = request.hops.clone();
        each = &[];
    }
    let name = |selector: &mut Selector, hop: &Hop| {
        selector.gateway = hop.gateway;
        selector.oif = (hop.oif != 0).then_some(hop.oif);
    };
    if selector.hops.is_empty() {
        name(&mut selector, &request.hops[0]);
    }
    selector.metric = (request.metric != 0).then_some(request.metric);
    selector.protocol = (body.protocol != 0).then_some(body.protocol);
    if !request.v6 {
        if body.kind != 0 {
            selector.kind = Some(Kind::from_rtm(body.kind).ok_or(Errno::EINVAL)?);
        }
        selector.prefsrc = request.prefsrc;
        selector.metrics = request.metrics;
        selector.scope = (body.scope != scope::NOWHERE).then_some(body.scope);
    }
    let table = request.table;
    // Linux goes on after a hop that is not there, and says so in the end.
    let mut last = Ok(());
    net.change_from(Some(origin), |draft| {
        if request.nexthop != 0 {
            leads(draft.config(), request.nexthop)?;
        }
        let boot = [table::LOCAL, table::MAIN, table::DEFAULT].contains(&table);
        if !boot && !draft.config().routes.has_table(table) {
            return refuse(Errno::ESRCH, "FIB table does not exist");
        }
        last = draft.delete_route(&selector).map(drop);
        for hop in each {
            name(&mut selector, hop);
            if let Err(error) = draft.delete_route(&selector) {
                last = Err(error);
            }
        }
        Ok(())
    })?;
    Ok(last?)
}

/// The route a packet takes, as `ip route get` asks.
pub(super) fn get(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (body, attributes) = parse::<RouteBody>(request)?;
    let v6 = is_v6(body.family)?;
    let Some(dst) = attributes.ip(rta::DST, v6)? else {
        return refuse(Errno::EINVAL, "No destination address");
    };
    let src = attributes.ip(rta::SRC, v6)?;
    let src = src.filter(|src| !src.is_unspecified());
    let word = |kind| attributes.u32(kind);
    let (iif, oif) = (word(rta::IIF)?.unwrap_or(0), word(rta::OIF)?.unwrap_or(0));
    let mark = word(rta::MARK)?.unwrap_or(0);
    let port = |kind| {
        attributes
            .array(kind)
            .map(|port| port.map_or(0, u16::from_be_bytes))
    };
    let mut flow = Flow {
        src,
        oif,
        mark,
        uid: word(rta::UID)?.unwrap_or_else(|| crate::process::cred().euid),
        tos: body.tos & !0x3,
        protocol: attributes.u8(rta::IP_PROTO)?.unwrap_or(0),
        sport: port(rta::SPORT)?,
        dport: port(rta::DPORT)?,
        iif: if iif != 0 { iif } else { LOOPBACK },
        ..Flow::to(dst)
    };
    inet::spread(net, &mut flow);
    let config = net.config();
    if oif != 0 {
        config.link(oif).ok_or(Errno::ENODEV)?;
    }
    let path = if iif != 0 {
        arriving(&config, &flow)?
    } else {
        if src.is_some_and(|src| !v6 && !config.is_local(src)) {
            return Err(Errno::ENETUNREACH.into());
        }
        config.path(&flow).map_err(inet::unroutable)?
    };
    // There is none when the interface is all that says where it goes.
    let route = config.find(&flow).map(|found| found.route);
    let mut writer = Writer::new(usize::MAX);
    let header = with(reply, kind::NEW_ROUTE);
    if body.flags & FIB_MATCH != 0 {
        let route = route.map_err(inet::unroutable)?;
        message(&mut writer, header, &config, route);
        return Ok(Answer::Reply(writer.into_bytes()));
    }
    let route = route.ok();
    let source = src
        .filter(|_| iif == 0)
        .or_else(|| config.source_along(&path, dst));
    let table = match route {
        Some(route) if v6 || body.flags & LOOKUP_TABLE != 0 => route.table,
        _ => table::MAIN,
    };
    let answer = RouteBody {
        family: body.family,
        dst_len: width(v6),
        src_len: if src.is_some() { width(v6) } else { 0 },
        tos: flow.tos,
        table: table_byte(table),
        protocol: route.filter(|_| v6).map_or(0, |route| route.protocol),
        scope: scope::UNIVERSE,
        kind: path.kind.rtm(),
        flags: if v6 { 0 } else { CLONED },
    };
    let ends = route.and_then(|route| config.end_of(route));
    writer.message(header, &answer, |out| {
        out.u32(rta::TABLE, table);
        out.ip(rta::DST, dst);
        if let Some(src) = src {
            out.ip(rta::SRC, src);
        }
        out.u32(rta::OIF, path.oif);
        if let Some(source) = source.filter(|_| v6 || src.is_none()) {
            out.ip(rta::PREFSRC, source);
        }
        gateway(out, v6, path.gateway);
        if let Some(route) = route {
            metrics(out, route.metrics());
        }
        if mark != 0 {
            out.u32(rta::MARK, mark);
        }
        if iif != 0 {
            out.u32(rta::IIF, iif);
        }
        if let Some(route) = route.filter(|_| v6) {
            out.u32(rta::PRIORITY, route.metric);
        }
        cacheinfo(out, ends, None);
    });
    Ok(Answer::Reply(writer.into_bytes()))
}

/// Where a packet of `flow` that came by an interface goes, and the errors
/// Linux has for those that go nowhere.
fn arriving(config: &Arc<Config>, flow: &Flow) -> Result<Path> {
    let Some(link) = config.link(flow.iif) else {
        return Err(Errno::ENODEV.into());
    };
    let flow = Flow {
        src: flow.src.or(Some(match flow.dst {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        })),
        ..*flow
    };
    let path = config.path(&flow);
    let local = path.is_ok_and(|path| path.is_local());
    if !local && !inet::forward::forwards(config, link, flow.dst.is_ipv6()) {
        return Err(Errno::EHOSTUNREACH.into());
    }
    let path = path.map_err(inet::unroutable)?;
    let out = (!local).then_some(path.oif);
    if !inet::forward::valid_source(config, link, &flow, out) {
        return Err(Errno::EXDEV.into());
    }
    Ok(path)
}
