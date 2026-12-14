//! The routing table for IPv4 and IPv6, as Linux keeps it: routes by
//! table, destination prefix and metric, inserted and deleted with the
//! semantics of `RTM_NEWROUTE` and `RTM_DELROUTE`, and looked up the way
//! Linux's default rules do: the local table, then main, then default;
//! in each, the longest prefix, then the lowest metric.
//!
//! Routes name interfaces by index only. A lookup goes through the
//! prefixes from the first choice to the last and ends at the first that
//! holds the address, which suits the few routes an interface or two make:
//! this machine's own addresses come first.

use alloc::vec::Vec;
use core::{cmp::Reverse, net::IpAddr, ops::BitAnd};

/// Table ids.
pub mod table {
    pub const DEFAULT: u32 = 253;
    pub const MAIN: u32 = 254;
    pub const LOCAL: u32 = 255;
}

/// Who added a route, `rtm_protocol`.
pub mod protocol {
    pub const KERNEL: u8 = 2;
    pub const BOOT: u8 = 3;
    pub const STATIC: u8 = 4;
    pub const RA: u8 = 9;
    pub const DHCP: u8 = 16;
}

/// How far a destination is, `rtm_scope`.
pub mod scope {
    pub const UNIVERSE: u8 = 0;
    pub const SITE: u8 = 200;
    pub const LINK: u8 = 253;
    pub const HOST: u8 = 254;
    pub const NOWHERE: u8 = 255;
}

/// What a route does with a packet, `rtm_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Unicast = 1,
    Local = 2,
    Broadcast = 3,
    Anycast = 4,
    Multicast = 5,
    Blackhole = 6,
    Unreachable = 7,
    Prohibit = 8,
    /// Ends the lookup in this table; the next one is searched.
    Throw = 9,
}

impl Kind {
    pub fn from_rtm(value: u8) -> Option<Kind> {
        Some(match value {
            1 => Kind::Unicast,
            2 => Kind::Local,
            3 => Kind::Broadcast,
            4 => Kind::Anycast,
            5 => Kind::Multicast,
            6 => Kind::Blackhole,
            7 => Kind::Unreachable,
            8 => Kind::Prohibit,
            9 => Kind::Throw,
            _ => return None,
        })
    }

    pub fn rtm(self) -> u8 {
        self as u8
    }
}

/// An address prefix with no bits set past its length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

fn width(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn mask_v4(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0)
}

fn mask_v6(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0)
}

fn mask(addr: IpAddr, len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) & mask_v4(len)).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & mask_v6(len)).into()),
    }
}

impl Prefix {
    /// The prefix `addr/len`; `None` when `len` passes the address's
    /// width or `addr` has bits set past it, which Linux refuses.
    pub fn new(addr: IpAddr, len: u8) -> Option<Prefix> {
        let prefix = Prefix::masked(addr, len)?;
        (prefix.addr == addr).then_some(prefix)
    }

    /// The prefix of length `len` that holds `addr`, as the subnet route of
    /// an address is made.
    pub fn masked(addr: IpAddr, len: u8) -> Option<Prefix> {
        (len <= width(addr)).then(|| Prefix {
            addr: mask(addr, len),
            len,
        })
    }

    pub fn addr(self) -> IpAddr {
        self.addr
    }

    pub fn len(self) -> u8 {
        self.len
    }

    /// Whether this is the default route's prefix.
    pub fn is_empty(self) -> bool {
        self.len == 0
    }

    pub fn contains(self, addr: IpAddr) -> bool {
        self.addr.is_ipv4() == addr.is_ipv4() && mask(addr, self.len) == self.addr
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub table: u32,
    pub dst: Prefix,
    pub kind: Kind,
    pub gateway: Option<IpAddr>,
    /// The output interface; zero for routes with none, such as
    /// unreachable ones.
    pub oif: u32,
    /// The source address for packets this route carries.
    pub prefsrc: Option<IpAddr>,
    pub metric: u32,
    pub protocol: u8,
    pub scope: u8,
}

impl Route {
    /// Routes that `RTM_NEWROUTE` treats as one: an exclusive insert
    /// refuses the second, a replace swaps it.
    fn same_slot(&self, other: &Route) -> bool {
        self.table == other.table && self.dst == other.dst && self.metric == other.metric
    }

    fn order(&self) -> (u32, bool, Prefix, u32) {
        (self.table, self.dst.addr.is_ipv6(), self.dst, self.metric)
    }
}

/// The netlink flags an insert carries, `NLM_F_*`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Insert {
    pub create: bool,
    pub exclusive: bool,
    pub replace: bool,
    pub append: bool,
}

impl Insert {
    /// `ip route add`.
    pub const ADD: Insert = Insert {
        create: true,
        exclusive: true,
        replace: false,
        append: false,
    };
    /// `ip route replace`.
    pub const REPLACE: Insert = Insert {
        create: true,
        exclusive: false,
        replace: true,
        append: false,
    };
    /// `ip route append`.
    pub const APPEND: Insert = Insert {
        create: true,
        exclusive: false,
        replace: false,
        append: true,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// `EEXIST`.
    Exists,
    /// Nothing matched: `ENOENT` for an insert, `ESRCH` for a delete.
    NotFound,
}

/// What a delete names. Fields left `None` match any route, as Linux's
/// `fib_table_delete` treats unspecified fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selector {
    pub table: u32,
    pub dst: Prefix,
    pub kind: Option<Kind>,
    pub gateway: Option<IpAddr>,
    pub oif: Option<u32>,
    pub prefsrc: Option<IpAddr>,
    pub metric: Option<u32>,
    pub protocol: Option<u8>,
    pub scope: Option<u8>,
}

impl Selector {
    /// A selector for every route to `dst` in `table`.
    pub fn new(table: u32, dst: Prefix) -> Selector {
        Selector {
            table,
            dst,
            kind: None,
            gateway: None,
            oif: None,
            prefsrc: None,
            metric: None,
            protocol: None,
            scope: None,
        }
    }

    pub fn matches(&self, route: &Route) -> bool {
        fn agrees<T: PartialEq>(wanted: Option<T>, value: T) -> bool {
            wanted.is_none_or(|wanted| wanted == value)
        }
        route.table == self.table
            && route.dst == self.dst
            && agrees(self.kind, route.kind)
            && (self.gateway.is_none() || self.gateway == route.gateway)
            && agrees(self.oif, route.oif)
            && (self.prefsrc.is_none() || self.prefsrc == route.prefsrc)
            && agrees(self.metric, route.metric)
            && agrees(self.protocol, route.protocol)
            && agrees(self.scope, route.scope)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Table {
    /// Sorted by table, family, prefix and metric; routes in one slot
    /// keep their insertion order, which decides among them.
    routes: Vec<Route>,
    /// The prefixes of the routes that lookups search, each before those
    /// that matter only where it does not match.
    v4: Vec<Choice<u32>>,
    v6: Vec<Choice<u128>>,
}

/// The addresses a route is for, those that are `bits` under `mask`, and
/// its place in the table.
#[derive(Clone, Copy, Debug)]
struct Choice<B> {
    mask: B,
    bits: B,
    route: usize,
}

impl Table {
    pub fn new() -> Table {
        Table::default()
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Every route, in the order dumps list them.
    pub fn iter(&self) -> impl Iterator<Item = &Route> {
        self.routes.iter()
    }

    /// Adds `route` with the semantics of Linux's `fib_table_insert`.
    pub fn insert(&mut self, route: Route, flags: Insert) -> Result<(), Error> {
        let start = self.routes.partition_point(|r| r.order() < route.order());
        let end = self.routes.partition_point(|r| r.order() <= route.order());
        debug_assert!(self.routes[start..end].iter().all(|r| r.same_slot(&route)));
        if start < end {
            if flags.exclusive {
                return Err(Error::Exists);
            }
            if flags.replace {
                self.routes[start] = route;
                self.reorder();
                return Ok(());
            }
            if self.routes[start..end].contains(&route) {
                return Err(Error::Exists);
            }
        }
        if !flags.create {
            return Err(Error::NotFound);
        }
        let at = if flags.append { end } else { start };
        self.routes.insert(at, route);
        self.reorder();
        Ok(())
    }

    /// Removes the first route `selector` matches.
    pub fn delete(&mut self, selector: &Selector) -> Result<Route, Error> {
        let at = self
            .routes
            .iter()
            .position(|route| selector.matches(route))
            .ok_or(Error::NotFound)?;
        let route = self.routes.remove(at);
        self.reorder();
        Ok(route)
    }

    /// Keeps the routes `keep` accepts, as when an address or an interface
    /// goes away.
    pub fn retain(&mut self, keep: impl FnMut(&Route) -> bool) {
        self.routes.retain(keep);
        self.reorder();
    }

    /// The route for packets to `dst`, through `oif` when the sender is
    /// bound to an interface. Routes with no interface match any.
    pub fn lookup(&self, dst: IpAddr, oif: Option<u32>) -> Option<&Route> {
        match dst {
            IpAddr::V4(v4) => self.first(&self.v4, u32::from(v4), oif),
            IpAddr::V6(v6) => self.first(&self.v6, u128::from(v6), oif),
        }
    }

    fn first<B>(&self, choices: &[Choice<B>], dst: B, oif: Option<u32>) -> Option<&Route>
    where
        B: Copy + PartialEq + BitAnd<Output = B>,
    {
        let mut thrown = None;
        for choice in choices {
            if dst & choice.mask != choice.bits {
                continue;
            }
            let route = &self.routes[choice.route];
            if thrown == Some(route.table)
                || oif.is_some_and(|oif| route.oif != 0 && route.oif != oif)
            {
                continue;
            }
            if route.kind != Kind::Throw {
                return Some(route);
            }
            thrown = Some(route.table);
        }
        None
    }

    /// Orders the choices of every destination again after the routes
    /// changed.
    fn reorder(&mut self) {
        let searched = |route: &Route| {
            [table::LOCAL, table::MAIN, table::DEFAULT]
                .iter()
                .position(|&id| id == route.table)
        };
        let mut order: Vec<(usize, usize)> = (self.routes.iter().enumerate())
            .filter_map(|(at, route)| Some((searched(route)?, at)))
            .collect();
        order.sort_by_key(|&(table, at)| {
            let route = &self.routes[at];
            (table, Reverse(route.dst.len), route.metric)
        });
        self.v4.clear();
        self.v6.clear();
        for (_, route) in order {
            let Prefix { addr, len } = self.routes[route].dst;
            match addr {
                IpAddr::V4(bits) => self.v4.push(Choice {
                    mask: mask_v4(len),
                    bits: bits.into(),
                    route,
                }),
                IpAddr::V6(bits) => self.v6.push(Choice {
                    mask: mask_v6(len),
                    bits: bits.into(),
                    route,
                }),
            }
        }
    }

    /// Whether `gateway` is directly reachable through `oif`: a route on
    /// that interface without a gateway of its own covers it. Linux
    /// refuses a gateway route otherwise.
    pub fn on_link(&self, gateway: IpAddr, oif: u32) -> bool {
        self.lookup(gateway, Some(oif)).is_some_and(|route| {
            route.oif == oif
                && route.gateway.is_none()
                && matches!(route.kind, Kind::Unicast | Kind::Local)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(text: &str) -> IpAddr {
        IpAddr::V6(text.parse::<Ipv6Addr>().unwrap())
    }

    fn prefix(addr: IpAddr, len: u8) -> Prefix {
        Prefix::new(addr, len).unwrap()
    }

    fn unicast(dst: Prefix, gateway: Option<IpAddr>, oif: u32, metric: u32) -> Route {
        Route {
            table: table::MAIN,
            dst,
            kind: Kind::Unicast,
            gateway,
            oif,
            prefsrc: None,
            metric,
            protocol: protocol::STATIC,
            scope: if gateway.is_some() {
                scope::UNIVERSE
            } else {
                scope::LINK
            },
        }
    }

    fn local(addr: IpAddr, oif: u32) -> Route {
        Route {
            table: table::LOCAL,
            kind: Kind::Local,
            prefsrc: Some(addr),
            protocol: protocol::KERNEL,
            scope: scope::HOST,
            ..unicast(prefix(addr, width(addr)), None, oif, 0)
        }
    }

    /// The table udhcpc leaves on QEMU's user network.
    fn dhcp_table() -> Table {
        let mut table = Table::new();
        let routes = [
            unicast(prefix(v4(0, 0, 0, 0), 0), Some(v4(10, 0, 2, 2)), 2, 0),
            unicast(prefix(v4(10, 0, 2, 0), 24), None, 2, 0),
            local(v4(10, 0, 2, 15), 2),
            local(v4(127, 0, 0, 1), 1),
            Route {
                kind: Kind::Broadcast,
                dst: prefix(v4(10, 0, 2, 255), 32),
                ..local(v4(10, 0, 2, 15), 2)
            },
        ];
        for route in routes {
            table.insert(route, Insert::ADD).unwrap();
        }
        table
    }

    #[test]
    fn prefixes_refuse_host_bits() {
        assert_eq!(Prefix::new(v4(10, 0, 2, 15), 24), None);
        assert_eq!(Prefix::new(v4(10, 0, 2, 0), 33), None);
        let subnet = Prefix::masked(v4(10, 0, 2, 15), 24).unwrap();
        assert_eq!((subnet.addr(), subnet.len()), (v4(10, 0, 2, 0), 24));
        assert!(subnet.contains(v4(10, 0, 2, 200)));
        assert!(!subnet.contains(v4(10, 0, 3, 1)));
        assert!(!subnet.contains(v6("::a00:20f")));
        let default = prefix(v4(0, 0, 0, 0), 0);
        assert!(default.contains(v4(1, 2, 3, 4)) && default.is_empty());
        let v6_net = Prefix::masked(v6("fec0::5054:ff:fe12:3456"), 64).unwrap();
        assert_eq!(v6_net.addr(), v6("fec0::"));
        assert!(Prefix::new(v6("fec0::1"), 128).is_some());
        assert_eq!(Prefix::new(v6("fec0::1"), 129), None);
    }

    #[test]
    fn longest_prefix_then_local_first() {
        let mut table = dhcp_table();
        table
            .insert(
                unicast(prefix(v4(10, 0, 0, 0), 8), Some(v4(10, 0, 2, 3)), 2, 0),
                Insert::ADD,
            )
            .unwrap();
        let via = |dst| table.lookup(dst, None).map(|r| (r.kind, r.gateway));
        assert_eq!(
            via(v4(1, 1, 1, 1)),
            Some((Kind::Unicast, Some(v4(10, 0, 2, 2))))
        );
        assert_eq!(via(v4(10, 0, 2, 3)), Some((Kind::Unicast, None)));
        assert_eq!(
            via(v4(10, 9, 0, 1)),
            Some((Kind::Unicast, Some(v4(10, 0, 2, 3))))
        );
        assert_eq!(via(v4(10, 0, 2, 15)), Some((Kind::Local, None)));
        assert_eq!(via(v4(10, 0, 2, 255)), Some((Kind::Broadcast, None)));
        assert_eq!(via(v4(127, 0, 0, 1)), Some((Kind::Local, None)));
        assert_eq!(table.lookup(v6("::1"), None), None);
    }

    #[test]
    fn ipv6_routes() {
        let mut table = Table::new();
        for route in [
            unicast(prefix(v6("::"), 0), Some(v6("fe80::2")), 2, 1024),
            unicast(prefix(v6("fec0::"), 64), None, 2, 256),
            unicast(prefix(v6("fe80::"), 64), None, 2, 256),
            local(v6("fec0::5054:ff:fe12:3456"), 2),
        ] {
            table.insert(route, Insert::ADD).unwrap();
        }
        let gateway = |dst| table.lookup(dst, None).map(|r| (r.kind, r.gateway));
        assert_eq!(
            gateway(v6("2001:db8::1")),
            Some((Kind::Unicast, Some(v6("fe80::2"))))
        );
        assert_eq!(gateway(v6("fec0::3")), Some((Kind::Unicast, None)));
        assert_eq!(
            gateway(v6("fec0::5054:ff:fe12:3456")),
            Some((Kind::Local, None))
        );
        assert_eq!(table.lookup(v4(1, 1, 1, 1), None), None);
    }

    #[test]
    fn lowest_metric_then_first_inserted() {
        let mut table = Table::new();
        let default = prefix(v4(0, 0, 0, 0), 0);
        let a = unicast(default, Some(v4(10, 0, 2, 2)), 2, 100);
        let b = unicast(default, Some(v4(10, 0, 3, 2)), 3, 50);
        table.insert(a, Insert::ADD).unwrap();
        table.insert(b, Insert::ADD).unwrap();
        assert_eq!(table.lookup(v4(1, 1, 1, 1), None), Some(&b));
        // A longer prefix wins over a lower metric.
        let subnet = unicast(prefix(v4(10, 0, 3, 0), 24), None, 3, 500);
        table.insert(subnet, Insert::ADD).unwrap();
        assert_eq!(table.lookup(v4(10, 0, 3, 7), None), Some(&subnet));
        // Bound to an interface: only its routes.
        assert_eq!(table.lookup(v4(1, 1, 1, 1), Some(2)), Some(&a));
        assert_eq!(table.lookup(v4(1, 1, 1, 1), Some(9)), None);

        // In one slot an append goes last, a plain create first.
        let c = unicast(default, Some(v4(10, 0, 4, 2)), 4, 50);
        table.insert(c, Insert::APPEND).unwrap();
        assert_eq!(table.lookup(v4(1, 1, 1, 1), None), Some(&b));
        let d = unicast(default, Some(v4(10, 0, 5, 2)), 5, 50);
        let create = Insert {
            create: true,
            ..Insert::default()
        };
        table.insert(d, create).unwrap();
        assert_eq!(table.lookup(v4(1, 1, 1, 1), None), Some(&d));
    }

    #[test]
    fn insert_flags() {
        let mut table = Table::new();
        let default = prefix(v4(0, 0, 0, 0), 0);
        let a = unicast(default, Some(v4(10, 0, 2, 2)), 2, 0);
        let b = unicast(default, Some(v4(10, 0, 2, 3)), 2, 0);
        // A replace without create finds nothing to replace.
        let replace_only = Insert {
            replace: true,
            ..Insert::default()
        };
        assert_eq!(table.insert(a, replace_only), Err(Error::NotFound));
        table.insert(a, Insert::ADD).unwrap();
        assert_eq!(table.insert(b, Insert::ADD), Err(Error::Exists));
        assert_eq!(table.insert(a, Insert::APPEND), Err(Error::Exists));
        table.insert(b, Insert::REPLACE).unwrap();
        assert_eq!(table.iter().copied().collect::<Vec<_>>(), vec![b]);
        // Another metric is another slot.
        table
            .insert(Route { metric: 10, ..a }, Insert::ADD)
            .unwrap();
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn delete_matches_what_is_given() {
        let mut table = dhcp_table();
        let default = prefix(v4(0, 0, 0, 0), 0);
        let mut other = unicast(default, Some(v4(10, 0, 2, 3)), 2, 0);
        other.protocol = protocol::DHCP;
        table.insert(other, Insert::APPEND).unwrap();
        let mut selector = Selector::new(table::MAIN, default);
        selector.gateway = Some(v4(10, 0, 2, 9));
        assert_eq!(table.delete(&selector), Err(Error::NotFound));
        selector.gateway = None;
        selector.protocol = Some(protocol::DHCP);
        assert_eq!(table.delete(&selector), Ok(other));
        // Unspecified fields match: the first default route goes.
        let removed = table.delete(&Selector::new(table::MAIN, default)).unwrap();
        assert_eq!(removed.gateway, Some(v4(10, 0, 2, 2)));
        assert_eq!(table.lookup(v4(1, 1, 1, 1), None), None);
        // The table must match too.
        let host = prefix(v4(10, 0, 2, 15), 32);
        assert_eq!(
            table.delete(&Selector::new(table::MAIN, host)),
            Err(Error::NotFound)
        );
        assert!(table.delete(&Selector::new(table::LOCAL, host)).is_ok());
        table.retain(|route| route.oif != 2);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn throw_and_unreachable() {
        let mut table = dhcp_table();
        let blocked = prefix(v4(192, 168, 0, 0), 16);
        table
            .insert(
                Route {
                    kind: Kind::Unreachable,
                    oif: 0,
                    gateway: None,
                    ..unicast(blocked, None, 0, 0)
                },
                Insert::ADD,
            )
            .unwrap();
        let found = table.lookup(v4(192, 168, 1, 1), Some(2)).unwrap();
        assert_eq!(found.kind, Kind::Unreachable);
        // A throw route in local hands the lookup on to main.
        table
            .insert(
                Route {
                    table: table::LOCAL,
                    kind: Kind::Throw,
                    ..unicast(prefix(v4(10, 0, 2, 0), 24), None, 0, 0)
                },
                Insert::ADD,
            )
            .unwrap();
        let found = table.lookup(v4(10, 0, 2, 7), None).unwrap();
        assert_eq!((found.table, found.kind), (table::MAIN, Kind::Unicast));
    }

    #[test]
    fn dump_order_does_not_depend_on_insertion() {
        let routes: Vec<Route> = dhcp_table().iter().copied().collect();
        let mut reversed = Table::new();
        for route in routes.iter().rev() {
            reversed.insert(*route, Insert::ADD).unwrap();
        }
        assert_eq!(reversed.iter().copied().collect::<Vec<_>>(), routes);
        assert_eq!(routes[0].table, table::MAIN);
        assert!(routes[0].dst.is_empty());
    }

    #[test]
    fn gateways_must_be_on_link() {
        let table = dhcp_table();
        assert!(table.on_link(v4(10, 0, 2, 2), 2));
        assert!(!table.on_link(v4(10, 0, 2, 2), 3));
        assert!(!table.on_link(v4(8, 8, 8, 8), 2));
    }
}
