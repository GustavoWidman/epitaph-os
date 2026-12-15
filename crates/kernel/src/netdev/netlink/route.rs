//! The requests of `NETLINK_ROUTE`, with the checks and errors of Linux's
//! `rtnetlink.c`, `devinet.c`, `addrconf.c` and the route code, and the
//! messages that describe links, addresses, routes and neighbors.
//!
//! What Linux has and this kernel does not is refused with `EOPNOTSUPP`
//! rather than ignored: renaming links and giving them new addresses,
//! peer addresses, multipath routes, route metrics and encapsulation, and
//! permanent neighbors.

use alloc::{sync::Arc, vec::Vec};
use core::{net::IpAddr, time::Duration};

use abi::{
    socket::{AF_INET, AF_INET6, AF_UNSPEC},
    Errno,
};
use net::{
    neighbor::Neighbor,
    netlink::{
        flags as nlm, group, ifa, ifla, kind, nda, rta, AddressBody, AttributeWriter, Attributes,
        Body, Error, Header, LinkBody, Message, NeighborBody, RouteBody, Writer,
    },
    route::{protocol, scope, table, Insert, Kind as RouteKind, Prefix, Route, Selector},
    wire::ethernet::Mac,
    Instant,
};

use crate::{
    inet,
    namespace::Net,
    netdev::{
        config::{address_flags, Address, Change, Config, Link, Origin, Path},
        flags, ioctl, neighbor, Kind, Name, LOOPBACK, MIN_MTU, NAME_SIZE,
    },
};

/// `RT_TABLE_UNSPEC`, which means the main table, and `RT_TABLE_COMPAT`,
/// which stands for a table past 255 that `RTA_TABLE` names.
const TABLE_UNSPEC: u32 = 0;
const TABLE_COMPAT: u8 = 252;

/// `RTM_F_CLONED`: of the route cache, which is empty, and of the answer to
/// a lookup. `RTM_F_LOOKUP_TABLE`: name the table the route is in.
const CLONED: u32 = 0x200;
const LOOKUP_TABLE: u32 = 0x1000;
/// `RTNH_F_ONLINK`: the gateway is on the link, whatever the routes say.
const ON_LINK: u32 = 4;

/// `IF_OPER_*`.
const OPER_UNKNOWN: u8 = 0;
const OPER_DOWN: u8 = 2;
const OPER_UP: u8 = 6;
/// `NTF_ROUTER`.
const NEIGHBOR_ROUTER: u8 = 0x80;
/// `IP6_RT_PRIO_USER`: the metric of an IPv6 route that names none.
const V6_METRIC: u32 = 1024;
/// The ticks a second has in `struct rta_cacheinfo`.
const USER_HZ: u64 = 100;

/// What answers a request.
pub enum Answer {
    /// Only an acknowledgment, if it was asked for.
    Done,
    /// One message, then that.
    Reply(Vec<u8>),
    /// A dump, which ends with a message of its own.
    Dump(Dump),
}

type Result<T> = core::result::Result<T, Errno>;

fn errno(error: Error) -> Errno {
    match error {
        Error::Truncated => Errno::EINVAL,
        Error::Range => Errno::ERANGE,
    }
}

/// Runs `request` on `net`, which came from `port`, or fails as it is
/// refused: only an `admin` changes anything.
pub fn request(net: &Net, port: u32, admin: bool, request: &Message) -> Result<Answer> {
    let header = request.header;
    if header.kind > kind::MAX {
        return Err(Errno::EOPNOTSUPP);
    }
    // Linux ignores a request without even a family.
    let Some(&family) = request.body().first() else {
        return Ok(Answer::Done);
    };
    // New, del, get and set, four types to each object.
    let get = header.kind % 4 == 2;
    if !get && !admin {
        return Err(Errno::EPERM);
    }
    let origin = Origin {
        port,
        seq: header.seq,
        echo: header.flags & nlm::ECHO != 0,
    };
    if get && header.flags & nlm::DUMP != 0 {
        return Dump::new(net, origin, family, request).map(Answer::Dump);
    }
    let reply = Header {
        kind: 0,
        flags: 0,
        seq: header.seq,
        port,
    };
    match header.kind {
        kind::GET_LINK => return get_link(net, request, reply),
        kind::GET_ADDRESS => return get_address(net, request, reply),
        kind::GET_ROUTE => return get_route(net, request, reply),
        kind::GET_NEIGHBOR => return get_neighbor(net, request, reply),
        kind::NEW_LINK | kind::SET_LINK => set_link(net, request, origin)?,
        kind::NEW_ADDRESS => new_address(net, request, origin)?,
        kind::DEL_ADDRESS => del_address(net, request, origin)?,
        kind::NEW_ROUTE => new_route(net, request, origin)?,
        kind::DEL_ROUTE => del_route(net, request, origin)?,
        kind::DEL_NEIGHBOR => del_neighbor(net, request)?,
        _ => return Err(Errno::EOPNOTSUPP),
    }
    Ok(Answer::Done)
}

/// The fixed body of `request` and its attributes.
fn parse<'a, T: Body>(request: &Message<'a>) -> Result<(T, Attributes<'a>)> {
    let (body, rest) = request.parse().map_err(errno)?;
    Ok((body, Attributes::new(rest)))
}

/// Whether `family` is IPv6, or an error when it is no IP family.
fn is_v6(family: u8) -> Result<bool> {
    match u32::from(family) {
        AF_INET => Ok(false),
        AF_INET6 => Ok(true),
        _ => Err(Errno::EOPNOTSUPP),
    }
}

fn family_of(addr: IpAddr) -> u8 {
    if addr.is_ipv6() {
        AF_INET6 as u8
    } else {
        AF_INET as u8
    }
}

fn width(v6: bool) -> u8 {
    if v6 {
        128
    } else {
        32
    }
}

/// Fails for attributes this kernel has no meaning for, where ignoring
/// them would do something else than asked.
fn refuse(attributes: &Attributes, unsupported: &[u16]) -> Result<()> {
    if attributes
        .iter()
        .any(|(kind, _)| unsupported.contains(&kind))
    {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(())
}

// Dumps.

enum Objects {
    Links(Vec<Link>),
    Addresses(Vec<Address>),
    Routes(Vec<Route>),
    Neighbors(Vec<Neighbor>),
}

/// A dump under way: what it lists, as it was when asked for, and how far
/// it got.
pub struct Dump {
    origin: Origin,
    config: Arc<Config>,
    objects: Objects,
    at: usize,
}

impl Dump {
    fn new(net: &Net, origin: Origin, family: u8, request: &Message) -> Result<Dump> {
        let config = net.config();
        let family = u32::from(family);
        // Another family's dump is every family's.
        let wanted = |addr: IpAddr| match family {
            AF_INET => addr.is_ipv4(),
            AF_INET6 => addr.is_ipv6(),
            _ => true,
        };
        let objects = match request.header.kind {
            kind::GET_LINK => Objects::Links(config.links.clone()),
            kind::GET_ADDRESS => {
                let addresses = config.addresses.iter().filter(|a| wanted(a.addr));
                let mut addresses: Vec<Address> = addresses.copied().collect();
                addresses.sort_by_key(|a| a.addr.is_ipv6());
                Objects::Addresses(addresses)
            }
            kind::GET_ROUTE => {
                let cached = request
                    .parse::<RouteBody>()
                    .is_ok_and(|(body, _)| body.flags & CLONED != 0);
                let routes = config.routes.iter().filter(|r| wanted(r.dst.addr()));
                let mut routes: Vec<Route> = routes.filter(|_| !cached).copied().collect();
                routes.sort_by_key(|r| r.dst.addr().is_ipv6());
                Objects::Routes(routes)
            }
            kind::GET_NEIGHBOR => {
                let attributes = request
                    .parse::<NeighborBody>()
                    .map_or(Attributes::new(&[]), |(_, rest)| Attributes::new(rest));
                let index = attributes.u32(nda::IFINDEX).map_err(errno)?;
                let mut neighbors = neighbor::entries(net);
                neighbors.retain(|n| {
                    wanted(n.key.addr) && index.is_none_or(|i| i == 0 || i == n.key.ifindex)
                });
                neighbors.sort_by_key(|n| n.key.addr.is_ipv6());
                Objects::Neighbors(neighbors)
            }
            _ => return Err(Errno::EOPNOTSUPP),
        };
        Ok(Dump {
            origin,
            config,
            objects,
            at: 0,
        })
    }

    /// The next messages, at most `limit` bytes of them, and whether they
    /// are the last. The end of the dump comes on its own, as it does from
    /// Linux: a program that has found what it looked for may skip the rest
    /// of what it received, and still read until the end comes.
    pub fn fill(&mut self, limit: usize) -> (Vec<u8>, bool) {
        let mut writer = Writer::new(limit);
        let header = Header {
            kind: 0,
            flags: nlm::MULTI,
            seq: self.origin.seq,
            port: self.origin.port,
        };
        let (config, at) = (&self.config, &mut self.at);
        let complete = match &self.objects {
            Objects::Links(links) => advance(links, at, |l| link(&mut writer, header, l, 0)),
            Objects::Addresses(addresses) => advance(addresses, at, |a| {
                address(&mut writer, with(header, kind::NEW_ADDRESS), a)
            }),
            Objects::Routes(routes) => advance(routes, at, |r| {
                route(&mut writer, with(header, kind::NEW_ROUTE), config, r)
            }),
            Objects::Neighbors(neighbors) => {
                advance(neighbors, at, |n| neighbor_message(&mut writer, header, n))
            }
        };
        let ended = complete && writer.is_empty() && writer.done(self.origin.seq, self.origin.port);
        (writer.into_bytes(), ended)
    }
}

/// Writes `items` from the `at`th on until one does not fit; true when all
/// are written.
fn advance<T>(items: &[T], at: &mut usize, mut write: impl FnMut(&T) -> bool) -> bool {
    while let Some(item) = items.get(*at) {
        if !write(item) {
            return false;
        }
        *at += 1;
    }
    true
}

fn with(header: Header, kind: u16) -> Header {
    Header { kind, ..header }
}

// Messages.

/// The message that announces `change`, and the group it goes to. The
/// request that made it, if one did, gives it its port and number.
pub fn notification(config: &Config, change: &Change, origin: Option<Origin>) -> (Vec<u8>, u32) {
    let mut writer = Writer::new(usize::MAX);
    let header = |kind| Header {
        kind,
        flags: 0,
        seq: origin.map_or(0, |origin| origin.seq),
        port: origin.map_or(0, |origin| origin.port),
    };
    let group = match change {
        Change::Link(index) => {
            if let Some(changed) = config.link(*index) {
                link(&mut writer, Header::default(), changed, u32::MAX);
            }
            group::LINK
        }
        Change::NewAddress(a) | Change::DelAddress(a) => {
            let kind = match change {
                Change::NewAddress(_) => kind::NEW_ADDRESS,
                _ => kind::DEL_ADDRESS,
            };
            address(&mut writer, header(kind), a);
            match a.addr {
                IpAddr::V4(_) => group::IPV4_ADDRESS,
                IpAddr::V6(_) => group::IPV6_ADDRESS,
            }
        }
        Change::NewRoute(r) | Change::DelRoute(r) => {
            let kind = match change {
                Change::NewRoute(_) => kind::NEW_ROUTE,
                _ => kind::DEL_ROUTE,
            };
            route(&mut writer, header(kind), config, r);
            match r.dst.addr() {
                IpAddr::V4(_) => group::IPV4_ROUTE,
                IpAddr::V6(_) => group::IPV6_ROUTE,
            }
        }
    };
    (writer.into_bytes(), group)
}

fn link(writer: &mut Writer, header: Header, link: &Link, change: u32) -> bool {
    let interface = &link.interface;
    let body = LinkBody {
        family: AF_UNSPEC as u8,
        hardware: interface.kind.hardware_type(),
        index: link.index() as i32,
        flags: link.all_flags(),
        change,
    };
    let (state, broadcast) = match interface.kind {
        Kind::Loopback => (OPER_UNKNOWN, Mac::ZERO),
        Kind::Ethernet if link.is_up() && interface.carrier() => (OPER_UP, Mac::BROADCAST),
        Kind::Ethernet => (OPER_DOWN, Mac::BROADCAST),
    };
    writer.message(with(header, kind::NEW_LINK), &body, |out| {
        out.string(ifla::IFNAME, interface.name.as_bytes());
        out.u32(ifla::TXQLEN, ioctl::TX_QUEUE_LEN as u32);
        out.u8(ifla::OPERSTATE, state);
        out.u8(ifla::LINKMODE, 0);
        out.u32(ifla::MTU, link.mtu as u32);
        // `lo` takes any MTU, which Linux shows as no bounds.
        let (least, most) = match interface.kind {
            Kind::Loopback => (0, 0),
            Kind::Ethernet => (MIN_MTU as u32, interface.max_mtu as u32),
        };
        out.u32(ifla::MIN_MTU, least);
        out.u32(ifla::MAX_MTU, most);
        out.u32(ifla::GROUP, 0);
        out.u32(ifla::PROMISCUITY, link.promiscuity);
        out.u32(ifla::ALLMULTI, link.all_multicast);
        out.u32(ifla::NUM_TX_QUEUES, 1);
        out.u32(ifla::NUM_RX_QUEUES, 1);
        out.u8(ifla::CARRIER, interface.carrier().into());
        out.string(ifla::QDISC, b"noqueue");
        out.bytes(ifla::ADDRESS, &interface.mac.0);
        out.bytes(ifla::BROADCAST, &broadcast.0);
        stats(out, link);
    })
}

/// `struct rtnl_link_stats64`, and the same in 32 bits.
fn stats(out: &mut AttributeWriter, link: &Link) {
    let stats = link.interface.stats();
    let mut counts = [0u64; 25];
    counts[..9].copy_from_slice(&[
        stats.rx_packets,
        stats.tx_packets,
        stats.rx_bytes,
        stats.tx_bytes,
        stats.rx_errors,
        stats.tx_errors,
        stats.rx_dropped,
        stats.tx_dropped,
        stats.rx_multicast,
    ]);
    let bytes: Vec<u8> = counts.iter().flat_map(|c| c.to_ne_bytes()).collect();
    out.bytes(ifla::STATS64, &bytes);
    let words: Vec<u32> = counts[..24].iter().map(|&c| c as u32).collect();
    out.words(ifla::STATS, &words);
}

/// The whole seconds from now until `at`; all ones when it never comes.
fn seconds_until(at: Option<Instant>) -> u32 {
    at.map_or(u32::MAX, |at| at.since(inet::now()).as_secs() as u32)
}

fn address(writer: &mut Writer, header: Header, address: &Address) -> bool {
    let v4 = address.addr.is_ipv4();
    let body = AddressBody {
        family: family_of(address.addr),
        prefix_len: address.prefix_len,
        flags: address.flags as u8,
        scope: address.scope,
        index: address.ifindex,
    };
    let preferred = if address.flags & address_flags::DEPRECATED != 0 {
        0
    } else {
        seconds_until(address.preferred_until)
    };
    let valid = seconds_until(address.valid_until);
    writer.message(header, &body, |out| {
        out.ip(ifa::ADDRESS, address.addr);
        if v4 {
            out.ip(ifa::LOCAL, address.addr);
        }
        if let Some(broadcast) = address.broadcast {
            out.ip(ifa::BROADCAST, broadcast.into());
        }
        if v4 {
            out.string(ifa::LABEL, address.label.as_bytes());
        }
        if address.protocol != 0 {
            out.u8(ifa::PROTO, address.protocol);
        }
        out.u32(ifa::FLAGS, address.flags);
        // When the address was made and last changed is not kept.
        out.words(ifa::CACHEINFO, &[preferred, valid, 0, 0]);
    })
}

/// The table's number as `rtm_table` holds it.
fn table_byte(table: u32) -> u8 {
    u8::try_from(table).unwrap_or(TABLE_COMPAT)
}

fn route(writer: &mut Writer, header: Header, config: &Config, route: &Route) -> bool {
    let v6 = route.dst.addr().is_ipv6();
    let body = RouteBody {
        family: family_of(route.dst.addr()),
        dst_len: route.dst.len(),
        src_len: 0,
        tos: 0,
        table: table_byte(route.table),
        protocol: route.protocol,
        scope: if v6 { scope::UNIVERSE } else { route.scope },
        kind: route.kind.rtm(),
        flags: 0,
    };
    let timed = config.timed_routes.iter().find(|(timed, _)| timed == route);
    let ends = timed.and_then(|&(_, at)| at);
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
        if let Some(gateway) = route.gateway {
            out.ip(rta::GATEWAY, gateway);
        }
        if route.oif != 0 {
            out.u32(rta::OIF, route.oif);
        }
        if v6 {
            route_cacheinfo(out, ends, failure(route.kind));
            out.u8(rta::PREF, 0);
        }
    })
}

/// `struct rta_cacheinfo`: when the route ends, zero for never, and the
/// error it gives.
fn route_cacheinfo(out: &mut AttributeWriter, ends: Option<Instant>, error: Option<Errno>) {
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
fn failure(kind: RouteKind) -> Option<Errno> {
    match kind {
        RouteKind::Blackhole => Some(Errno::EINVAL),
        RouteKind::Unreachable => Some(Errno::EHOSTUNREACH),
        RouteKind::Prohibit => Some(Errno::EACCES),
        RouteKind::Throw => Some(Errno::EAGAIN),
        _ => None,
    }
}

fn neighbor_message(writer: &mut Writer, header: Header, neighbor: &Neighbor) -> bool {
    let body = NeighborBody {
        family: family_of(neighbor.key.addr),
        index: neighbor.key.ifindex as i32,
        state: neighbor.state.nud(),
        flags: if neighbor.router { NEIGHBOR_ROUTER } else { 0 },
        kind: RouteKind::Unicast.rtm(),
    };
    writer.message(with(header, kind::NEW_NEIGHBOR), &body, |out| {
        out.ip(nda::DST, neighbor.key.addr);
        if let Some(mac) = neighbor.mac {
            out.bytes(nda::LLADDR, &mac.0);
        }
    })
}

// Links.

/// The link `index` names, or the attribute `IFLA_IFNAME` when it is not
/// positive: `EINVAL` when neither does.
fn find_link<'a>(config: &'a Config, index: i32, attributes: &Attributes) -> Result<&'a Link> {
    if index > 0 {
        return config.link(index as u32).ok_or(Errno::ENODEV);
    }
    let name = attributes.string(ifla::IFNAME).ok_or(Errno::EINVAL)?;
    if name.len() >= NAME_SIZE {
        return Err(Errno::ERANGE);
    }
    config.link_named(name).ok_or(Errno::ENODEV)
}

fn get_link(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (body, attributes) = parse::<LinkBody>(request)?;
    let config = net.config();
    let found = find_link(&config, body.index, &attributes)?;
    let mut writer = Writer::new(usize::MAX);
    link(&mut writer, reply, found, 0);
    Ok(Answer::Reply(writer.into_bytes()))
}

/// `RTM_SETLINK`, and `RTM_NEWLINK` of a link there is: its MTU and flags.
fn set_link(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let (body, attributes) = parse::<LinkBody>(request)?;
    if body.index < 0 {
        return Err(Errno::EINVAL);
    }
    let config = net.config();
    let flags = request.header.flags;
    let new = request.header.kind == kind::NEW_LINK;
    let link = match find_link(&config, body.index, &attributes) {
        // Links are cards and `lo`: none is made here.
        Err(Errno::ENODEV | Errno::EINVAL) if new && flags & nlm::CREATE != 0 => {
            return Err(Errno::EOPNOTSUPP)
        }
        Err(Errno::EINVAL) if new => return Err(Errno::ENODEV),
        found => found?,
    };
    if new && flags & nlm::EXCL != 0 {
        return Err(Errno::EEXIST);
    }
    if new && flags & nlm::REPLACE != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let renamed = attributes
        .string(ifla::IFNAME)
        .is_some_and(|name| !name.is_empty() && name != link.interface.name.as_bytes());
    let known = [ifla::IFNAME, ifla::MTU, ifla::EXT_MASK];
    if renamed || attributes.iter().any(|(kind, _)| !known.contains(&kind)) {
        return Err(Errno::EOPNOTSUPP);
    }
    let mtu = attributes.u32(ifla::MTU).map_err(errno)?;
    let index = link.index();
    net.change_from(Some(origin), |draft| {
        if let Some(mtu) = mtu {
            draft.set_mtu(index, mtu as usize)?;
        }
        if body.flags != 0 || body.change != 0 {
            let held = draft.config().link(index).map_or(0, |link| link.flags);
            let mask = if body.change == 0 {
                u32::MAX
            } else {
                body.change
            };
            let wanted = body.flags & mask | held & !mask;
            draft.set_flags(index, wanted & flags::SETTABLE)?;
        }
        Ok(())
    })
}

// Addresses.

/// The lifetimes of an `IFA_CACHEINFO`: when the address is deprecated and
/// when it ends, `EINVAL` for one that has ended or is preferred for longer
/// than it is valid.
fn lifetimes(attributes: &Attributes) -> Result<(u32, u32)> {
    let Some(info) = attributes.array::<16>(ifa::CACHEINFO).map_err(errno)? else {
        return Ok((u32::MAX, u32::MAX));
    };
    let [p0, p1, p2, p3, v0, v1, v2, v3, ..] = info;
    let preferred = u32::from_ne_bytes([p0, p1, p2, p3]);
    let valid = u32::from_ne_bytes([v0, v1, v2, v3]);
    if valid == 0 || preferred > valid {
        return Err(Errno::EINVAL);
    }
    Ok((preferred, valid))
}

fn new_address(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let (body, attributes) = parse::<AddressBody>(request)?;
    let v6 = is_v6(body.family)?;
    refuse(&attributes, &[ifa::RT_PRIORITY])?;
    let ip = |kind| attributes.ip(kind, v6).map_err(errno);
    let (local, prefix) = (ip(ifa::LOCAL)?, ip(ifa::ADDRESS)?);
    // An IPv6 request may name the address as the prefix alone.
    let addr = if v6 { local.or(prefix) } else { local };
    if body.prefix_len > width(v6) {
        return Err(Errno::EINVAL);
    }
    let addr = addr.ok_or(Errno::EINVAL)?;
    if prefix.is_some_and(|prefix| prefix != addr) {
        return Err(Errno::EOPNOTSUPP);
    }
    let (preferred, valid) = lifetimes(&attributes)?;
    let config = net.config();
    let link = config.link(body.index).ok_or(Errno::ENODEV)?;
    let label = match attributes.string(ifa::LABEL) {
        Some(label) if !v6 => Name::new(label).ok_or(Errno::ERANGE)?,
        _ => link.interface.name,
    };
    if addr.is_unspecified() && !v6 {
        // Linux takes the request and adds nothing.
        return Ok(());
    }
    let loopback = link.index() == LOOPBACK;
    if v6 && (addr.is_unspecified() || addr.is_multicast() || (addr.is_loopback() && !loopback)) {
        return Err(Errno::EADDRNOTAVAIL);
    }
    let asked = attributes.u32(ifa::FLAGS).map_err(errno)?;
    let asked = asked.unwrap_or(body.flags.into());
    let mut flags = asked & address_flags::NOPREFIXROUTE;
    if v6 {
        flags |= asked & address_flags::NODAD;
    }
    if valid == u32::MAX {
        flags |= address_flags::PERMANENT;
    }
    if preferred == 0 {
        flags |= address_flags::DEPRECATED;
    }
    let now = inet::now();
    let after =
        |seconds: u32| (seconds != u32::MAX).then(|| now + Duration::from_secs(u64::from(seconds)));
    let mut address = Address::permanent(body.index, label, addr, body.prefix_len);
    if !v6 {
        address.scope = body.scope;
        address.broadcast = match ip(ifa::BROADCAST)? {
            Some(IpAddr::V4(broadcast)) if !broadcast.is_unspecified() => Some(broadcast),
            _ => None,
        };
    }
    address.flags = flags;
    address.valid_until = after(valid);
    address.preferred_until = after(preferred);
    let header = request.header.flags;
    let replace = header & nlm::REPLACE != 0 && header & nlm::EXCL == 0;
    net.change_from(Some(origin), |draft| match draft.add_address(address) {
        Err(Errno::EEXIST) if replace => draft.update_address(address),
        result => result,
    })
}

fn del_address(net: &Net, request: &Message, origin: Origin) -> Result<()> {
    let (body, attributes) = parse::<AddressBody>(request)?;
    let v6 = is_v6(body.family)?;
    let ip = |kind| attributes.ip(kind, v6).map_err(errno);
    let (local, prefix) = (ip(ifa::LOCAL)?, ip(ifa::ADDRESS)?);
    if v6 && (body.prefix_len > 128 || local.or(prefix).is_none()) {
        return Err(Errno::EINVAL);
    }
    let label = attributes.string(ifa::LABEL);
    net.change_from(Some(origin), |draft| {
        let config = draft.config();
        config.link(body.index).ok_or(Errno::ENODEV)?;
        // Of an IPv4 address, each thing the request names must match.
        let matches = |a: &&Address| {
            if v6 {
                return Some(a.addr) == local.or(prefix) && a.prefix_len == body.prefix_len;
            }
            a.addr.is_ipv4()
                && local.is_none_or(|local| local == a.addr)
                && label.is_none_or(|label| label == a.label.as_bytes())
                && prefix.is_none_or(|prefix| {
                    body.prefix_len == a.prefix_len && a.prefix().contains(prefix)
                })
        };
        let address = *config
            .addresses_of(body.index)
            .find(matches)
            .ok_or(Errno::EADDRNOTAVAIL)?;
        draft.remove_address(&address)
    })
}

/// One address: Linux looks up IPv6 ones only.
fn get_address(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (body, attributes) = parse::<AddressBody>(request)?;
    if !is_v6(body.family)? {
        return Err(Errno::EOPNOTSUPP);
    }
    let ip = |kind| attributes.ip(kind, true).map_err(errno);
    let addr = ip(ifa::LOCAL)?.or(ip(ifa::ADDRESS)?).ok_or(Errno::EINVAL)?;
    let config = net.config();
    let found = config
        .addresses
        .iter()
        .find(|a| a.addr == addr && (body.index == 0 || a.ifindex == body.index))
        .ok_or(Errno::EADDRNOTAVAIL)?;
    let mut writer = Writer::new(usize::MAX);
    address(&mut writer, with(reply, kind::NEW_ADDRESS), found);
    Ok(Answer::Reply(writer.into_bytes()))
}

// Routes.

/// What a request about a route says.
struct Request {
    body: RouteBody,
    v6: bool,
    table: u32,
    dst: Prefix,
    gateway: Option<IpAddr>,
    prefsrc: Option<IpAddr>,
    oif: u32,
    metric: u32,
}

impl Request {
    fn parse(request: &Message) -> Result<Request> {
        let (body, attributes) = parse::<RouteBody>(request)?;
        let v6 = is_v6(body.family)?;
        refuse(
            &attributes,
            &[
                rta::METRICS,
                rta::MULTIPATH,
                rta::VIA,
                rta::ENCAP,
                rta::EXPIRES,
                rta::NH_ID,
            ],
        )?;
        // No route is chosen by source or type of service.
        if body.src_len != 0 || body.tos != 0 || body.dst_len > width(v6) {
            return Err(Errno::EINVAL);
        }
        let ip = |kind| attributes.ip(kind, v6).map_err(errno);
        let word = |kind| attributes.u32(kind).map_err(errno);
        let any = IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED);
        let any = if v6 {
            IpAddr::V6(core::net::Ipv6Addr::UNSPECIFIED)
        } else {
            any
        };
        let addr = ip(rta::DST)?.unwrap_or(any);
        // Linux refuses host bits in an IPv4 prefix and clears them in an
        // IPv6 one.
        let dst = if v6 {
            Prefix::masked(addr, body.dst_len)
        } else {
            Prefix::new(addr, body.dst_len)
        };
        let table = word(rta::TABLE)?.unwrap_or(body.table.into());
        Ok(Request {
            body,
            v6,
            table: match table {
                TABLE_UNSPEC => table::MAIN,
                table => table,
            },
            dst: dst.ok_or(Errno::EINVAL)?,
            gateway: ip(rta::GATEWAY)?.filter(|gateway| !gateway.is_unspecified()),
            prefsrc: ip(rta::PREFSRC)?.filter(|source| !source.is_unspecified()),
            oif: word(rta::OIF)?.unwrap_or(0),
            metric: word(rta::PRIORITY)?.unwrap_or(0),
        })
    }

    /// The route to add, with its interface and gateway checked against
    /// `config`.
    fn route(&self, config: &Config) -> Result<Route> {
        let kind = match (self.body.kind, self.v6) {
            (0, true) => RouteKind::Unicast,
            (kind, _) => RouteKind::from_rtm(kind).ok_or(Errno::EINVAL)?,
        };
        let mut route = Route {
            table: self.table,
            dst: self.dst,
            kind,
            gateway: self.gateway,
            oif: self.oif,
            prefsrc: self.prefsrc,
            metric: self.metric,
            protocol: self.body.protocol,
            scope: self.body.scope,
        };
        if self.v6 {
            self.check_v6(config, &mut route)?;
        } else {
            self.check_v4(config, &mut route)?;
        }
        if route
            .prefsrc
            .is_some_and(|source| !config.is_local(source) && source != route.dst.addr())
        {
            return Err(Errno::EINVAL);
        }
        Ok(route)
    }

    /// `fib_create_info` and `fib_check_nh`.
    fn check_v4(&self, config: &Config, route: &mut Route) -> Result<()> {
        let least = match route.kind {
            RouteKind::Local => scope::HOST,
            RouteKind::Broadcast | RouteKind::Anycast => scope::LINK,
            _ => scope::UNIVERSE,
        };
        if route.scope < least || route.scope > scope::HOST {
            return Err(Errno::EINVAL);
        }
        if failure(route.kind).is_some() {
            return match (route.gateway, route.oif) {
                (None, 0) => Ok(()),
                _ => Err(Errno::EINVAL),
            };
        }
        if route.scope == scope::HOST {
            if route.gateway.is_some() {
                return Err(Errno::EINVAL);
            }
            return config.link(route.oif).map(|_| ()).ok_or(Errno::ENODEV);
        }
        if let Some(gateway) = route.gateway {
            if self.body.flags & ON_LINK != 0 {
                if route.scope >= scope::LINK || gateway.is_multicast() || config.is_local(gateway)
                {
                    return Err(Errno::EINVAL);
                }
            } else {
                route.oif = next_hop(config, gateway, route.oif)?.oif;
            }
        }
        up(config, route.oif)
    }

    /// `ip6_route_info_create`.
    fn check_v6(&self, config: &Config, route: &mut Route) -> Result<()> {
        route.scope = scope::UNIVERSE;
        if route.metric == 0 {
            route.metric = V6_METRIC;
        }
        if route.protocol == 0 {
            route.protocol = protocol::BOOT;
        }
        if failure(route.kind).is_some() {
            (route.gateway, route.oif) = (None, 0);
            return Ok(());
        }
        if let Some(gateway) = route.gateway {
            if config.is_local(gateway) || gateway.is_multicast() || route.oif == LOOPBACK {
                return Err(Errno::EINVAL);
            }
            if self.body.flags & ON_LINK == 0 {
                let via = next_hop(config, gateway, route.oif);
                route.oif = via.map_err(|_| Errno::EHOSTUNREACH)?.oif;
            }
        }
        up(config, route.oif)
    }
}

/// The route that reaches `gateway` without another, through `oif` unless
/// zero.
fn next_hop(config: &Config, gateway: IpAddr, oif: u32) -> Result<Route> {
    let via = config
        .routes
        .lookup(gateway, (oif != 0).then_some(oif))
        .filter(|via| via.gateway.is_none())
        .ok_or(Errno::ENETUNREACH)?;
    match via.kind {
        RouteKind::Unicast | RouteKind::Local => Ok(*via),
        _ => Err(Errno::EINVAL),
    }
}

/// Fails unless interface `index` is there and up.
fn up(config: &Config, index: u32) -> Result<()> {
    match config.link(index) {
        Some(link) if link.is_up() => Ok(()),
        Some(_) => Err(Errno::ENETDOWN),
        None => Err(Errno::ENODEV),
    }
}

fn new_route(net: &Net, message: &Message, origin: Origin) -> Result<()> {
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
        draft.add_route(route, insert)
    })
}

/// `RTM_DELROUTE`: the first route with all that the request names.
fn del_route(net: &Net, message: &Message, origin: Origin) -> Result<()> {
    let request = Request::parse(message)?;
    let body = request.body;
    let mut selector = Selector::new(request.table, request.dst);
    selector.gateway = request.gateway;
    selector.oif = (request.oif != 0).then_some(request.oif);
    selector.metric = (request.metric != 0).then_some(request.metric);
    selector.protocol = (body.protocol != 0).then_some(body.protocol);
    if !request.v6 {
        if body.kind != 0 {
            selector.kind = Some(RouteKind::from_rtm(body.kind).ok_or(Errno::EINVAL)?);
        }
        selector.prefsrc = request.prefsrc;
        selector.scope = (body.scope != scope::NOWHERE).then_some(body.scope);
    }
    net.change_from(Some(origin), |draft| {
        draft.delete_route(&selector).map(|_| ())
    })
}

/// The route packets to one address take, as `ip route get` asks.
fn get_route(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (body, attributes) = parse::<RouteBody>(request)?;
    let v6 = is_v6(body.family)?;
    // The way of a packet from outside is not for this host to say: it
    // forwards none.
    refuse(&attributes, &[rta::IIF])?;
    let ip = |kind| attributes.ip(kind, v6).map_err(errno);
    let dst = ip(rta::DST)?.ok_or(Errno::EINVAL)?;
    let src = ip(rta::SRC)?.filter(|src| !src.is_unspecified());
    let oif = attributes.u32(rta::OIF).map_err(errno)?.unwrap_or(0);
    let config = net.config();
    if oif != 0 {
        config.link(oif).ok_or(Errno::ENODEV)?;
    }
    if src.is_some_and(|src| !v6 && !config.is_local(src)) {
        return Err(Errno::EINVAL);
    }
    let path = config.path(dst, oif).ok_or_else(|| {
        let route = config.route(dst, oif);
        route
            .and_then(|route| failure(route.kind))
            .unwrap_or(Errno::ENETUNREACH)
    })?;
    let Path { route, local, .. } = path;
    let source = src.or_else(|| config.source_along(&path, dst));
    let table = if v6 || body.flags & LOOKUP_TABLE != 0 {
        route.table
    } else {
        table::MAIN
    };
    let answer = RouteBody {
        family: body.family,
        dst_len: width(v6),
        src_len: if src.is_some() { width(v6) } else { 0 },
        tos: 0,
        table: table_byte(table),
        protocol: if v6 { route.protocol } else { 0 },
        scope: scope::UNIVERSE,
        kind: route.kind.rtm(),
        flags: if v6 { 0 } else { CLONED },
    };
    let timed = config
        .timed_routes
        .iter()
        .find(|(timed, _)| *timed == route);
    let ends = timed.and_then(|&(_, at)| at);
    let mut writer = Writer::new(usize::MAX);
    writer.message(with(reply, kind::NEW_ROUTE), &answer, |out| {
        out.u32(rta::TABLE, table);
        out.ip(rta::DST, dst);
        if let Some(src) = src {
            out.ip(rta::SRC, src);
        }
        out.u32(rta::OIF, if local { LOOPBACK } else { route.oif });
        if let Some(source) = source.filter(|_| v6 || src.is_none()) {
            out.ip(rta::PREFSRC, source);
        }
        if let Some(gateway) = route.gateway {
            out.ip(rta::GATEWAY, gateway);
        }
        if v6 {
            out.u32(rta::PRIORITY, route.metric);
        }
        route_cacheinfo(out, ends, None);
    });
    Ok(Answer::Reply(writer.into_bytes()))
}

// Neighbors.

/// The neighbor a request names.
fn neighbor_key(net: &Net, request: &Message) -> Result<(u32, IpAddr)> {
    let (body, attributes) = parse::<NeighborBody>(request)?;
    let v6 = match is_v6(body.family) {
        Ok(v6) => v6,
        Err(_) => return Err(Errno::EAFNOSUPPORT),
    };
    if attributes.get(nda::DST).is_none() {
        return Err(Errno::EINVAL);
    }
    let addr = attributes.ip(nda::DST, v6).map_err(|_| Errno::EINVAL)?;
    let index = u32::try_from(body.index).map_err(|_| Errno::ENODEV)?;
    if index != 0 {
        net.config().link(index).ok_or(Errno::ENODEV)?;
    }
    Ok((index, addr.ok_or(Errno::EINVAL)?))
}

fn get_neighbor(net: &Net, request: &Message, reply: Header) -> Result<Answer> {
    let (index, addr) = neighbor_key(net, request)?;
    if index == 0 {
        return Err(Errno::EINVAL);
    }
    let entries = neighbor::entries(net);
    let found = entries
        .iter()
        .find(|n| (n.key.ifindex, n.key.addr) == (index, addr))
        .ok_or(Errno::ENOENT)?;
    let mut writer = Writer::new(usize::MAX);
    neighbor_message(&mut writer, reply, found);
    Ok(Answer::Reply(writer.into_bytes()))
}

fn del_neighbor(net: &Net, request: &Message) -> Result<()> {
    let (index, addr) = neighbor_key(net, request)?;
    if index == 0 {
        return Err(Errno::EINVAL);
    }
    if neighbor::remove(net, index, addr) {
        Ok(())
    } else {
        Err(Errno::ENOENT)
    }
}
