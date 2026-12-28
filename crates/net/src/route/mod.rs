//! The routing tables for IPv4 and IPv6, as Linux keeps them: any number
//! of tables with their routes by destination prefix and metric, inserted
//! and deleted with the semantics of `RTM_NEWROUTE` and `RTM_DELROUTE`, and
//! looked up in the order the rules of policy routing say; in each, the
//! longest prefix, then the lowest metric.
//!
//! A table is a [`trie`] for each family, so a lookup costs the same few
//! steps whatever the number of routes. A copy of the tables shares their
//! nodes, and a change copies the few it passes.
//!
//! Routes name interfaces by index only.

mod rule;
mod sweep;
pub mod trie;

use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};
use core::{
    cmp::{Ordering, Reverse},
    net::IpAddr,
};

use crate::pieces::Pieces;
pub use rule::{Action, Flow, Interface, Refusal, Rule, Rules, PROTOCOL_KERNEL as RULE_AT_BOOT};
use sweep::Leaving;
pub use sweep::{Budget, News, Sweep};
use trie::{Key, Trie};

use crate::nexthop::Leads;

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
    pub const fn from_rtm(value: u8) -> Option<Kind> {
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

/// An address from its first bit on, for a [`Trie`].
fn bits(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(v4) => u128::from(u32::from(v4)) << 96,
        IpAddr::V6(v6) => u128::from(v6),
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

    fn key(self) -> Key {
        Key {
            bits: bits(self.addr),
            len: self.len,
        }
    }
}

/// One way a route leaves by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop {
    /// The router to hand packets to, of either family; without one the
    /// destination is on the link.
    pub gateway: Option<IpAddr>,
    /// The output interface; zero for routes with none, such as
    /// unreachable ones.
    pub oif: u32,
    /// `RTNH_F_ONLINK`: the gateway is on the link, whatever the routes
    /// say.
    pub onlink: bool,
    /// Its share of the packets, among the weights of the route's hops.
    pub weight: u16,
}

/// How a router ranks among others, `ICMPV6_ROUTER_PREF_*` (RFC 4191 section
/// 2.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Preference {
    Low,
    #[default]
    Medium,
    High,
}

impl Preference {
    /// The rank that `value` says. The one that is reserved is medium.
    pub fn from_value(value: u8) -> Preference {
        match value {
            1 => Preference::High,
            3 => Preference::Low,
            _ => Preference::Medium,
        }
    }

    pub fn value(self) -> u8 {
        match self {
            Preference::Medium => 0,
            Preference::High => 1,
            Preference::Low => 3,
        }
    }
}

/// The most hops that IPv6 routes join to and that a group of nexthops has,
/// so that a message that lists them has a length its attributes can hold.
pub const MOST_HOPS: usize = 1024;

/// `RTAX_*`, the metrics of a route.
pub mod rtax {
    pub const LOCK: usize = 1;
    pub const MTU: usize = 2;
    pub const ADVMSS: usize = 8;
    pub const CC_ALGO: usize = 16;
    pub const MAX: usize = 17;
}

/// A route's metrics by their `RTAX_*` number, zero for one not set.
pub type Metrics = [u32; rtax::MAX + 1];

/// What few routes have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extra {
    /// Every hop of a route with more than one, the first included.
    pub hops: Arc<[Hop]>,
    pub metrics: Metrics,
    /// The nexthop object whose hops the route has, zero for its own.
    pub nexthop: u32,
    /// That nexthop drops what it gets.
    pub blackhole: bool,
    /// The rank of an IPv6 route among those of its metric.
    pub preference: Preference,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub table: u32,
    pub dst: Prefix,
    pub kind: Kind,
    /// The type of service of the packets it is for, zero for any.
    pub tos: u8,
    /// The first hop, which most routes have alone.
    pub gateway: Option<IpAddr>,
    pub oif: u32,
    pub onlink: bool,
    /// The source address for packets this route carries.
    pub prefsrc: Option<IpAddr>,
    pub metric: u32,
    pub protocol: u8,
    pub scope: u8,
    pub extra: Option<Arc<Extra>>,
}

impl Route {
    /// A route with nothing but what every route has.
    pub fn new(table: u32, dst: Prefix, kind: Kind) -> Route {
        Route {
            table,
            dst,
            kind,
            tos: 0,
            gateway: None,
            oif: 0,
            onlink: false,
            prefsrc: None,
            metric: 0,
            protocol: protocol::KERNEL,
            scope: scope::UNIVERSE,
            extra: None,
        }
    }

    /// The hops of a route with several, or none.
    pub fn several(&self) -> &[Hop] {
        self.extra.as_ref().map_or(&[], |extra| &extra.hops)
    }

    pub fn first_hop(&self) -> Hop {
        let weight = self.several().first().map_or(1, |hop| hop.weight);
        Hop {
            gateway: self.gateway,
            oif: self.oif,
            onlink: self.onlink,
            weight,
        }
    }

    pub fn hops(&self) -> impl Iterator<Item = Hop> + Clone + '_ {
        let several = self.several();
        let one = several.is_empty().then(|| self.first_hop());
        one.into_iter().chain(several.iter().copied())
    }

    /// Gives the route `hops`, which are one at least.
    pub fn set_hops(&mut self, hops: &[Hop]) {
        self.set_first(hops[0]);
        let several = if hops.len() > 1 { hops } else { &[] };
        self.change_extra(|extra| extra.hops = several.into());
    }

    fn set_first(&mut self, hop: Hop) {
        self.gateway = hop.gateway;
        self.oif = hop.oif;
        self.onlink = hop.onlink;
    }

    pub fn metrics(&self) -> &Metrics {
        const NONE: Metrics = [0; rtax::MAX + 1];
        self.extra.as_ref().map_or(&NONE, |extra| &extra.metrics)
    }

    pub fn set_metrics(&mut self, metrics: Metrics) {
        self.change_extra(|extra| extra.metrics = metrics);
    }

    /// The id of the nexthop object the route names, zero for none.
    pub fn nexthop(&self) -> u32 {
        self.extra.as_ref().map_or(0, |extra| extra.nexthop)
    }

    /// Whether the nexthop object the route names drops what it gets.
    pub fn is_blackhole(&self) -> bool {
        self.extra.as_ref().is_some_and(|extra| extra.blackhole)
    }

    pub fn preference(&self) -> Preference {
        let extra = self.extra.as_ref();
        extra.map_or(Preference::default(), |extra| extra.preference)
    }

    pub fn set_preference(&mut self, preference: Preference) {
        self.change_extra(|extra| extra.preference = preference);
    }

    /// Has the route go by nexthop object `id`, which leads to `leads`. One
    /// that drops packets shows as on interface `loopback`.
    pub fn follow(&mut self, id: u32, leads: &Leads, loopback: u32) {
        let several = match leads {
            Leads::Hops(hops) => {
                self.set_first(hops[0]);
                Some(hops).filter(|hops| hops.len() > 1)
            }
            Leads::Blackhole => {
                (self.gateway, self.oif, self.onlink) = (None, loopback, false);
                None
            }
        };
        self.change_extra(|extra| {
            extra.hops = several.cloned().unwrap_or_default();
            extra.nexthop = id;
            extra.blackhole = *leads == Leads::Blackhole;
        });
    }

    fn change_extra(&mut self, change: impl FnOnce(&mut Extra)) {
        let mut extra = self.extra.as_deref().cloned().unwrap_or_default();
        change(&mut extra);
        self.extra = (extra != Extra::default()).then(|| Arc::new(extra));
    }

    /// Whether some hop leaves by interface `oif`.
    pub fn passes(&self, oif: u32) -> bool {
        self.hops().any(|hop| hop.oif == oif)
    }

    /// The order of the routes of one prefix. Routes it has as equal are
    /// one to `RTM_NEWROUTE`: an exclusive insert refuses the second, a
    /// replace swaps it.
    fn order(&self) -> (Reverse<u8>, u32) {
        (Reverse(self.tos), self.metric)
    }

    /// Puts the route behind those of `list` that lookups try before it: of
    /// the same metric, the ones of routers that rank as high, or higher.
    fn put_in(self, list: &mut Pieces<Route>) {
        let rank = |route: &Route| (route.order(), Reverse(route.preference()));
        let own = rank(&self);
        list.insert_new(|held| rank(held) <= own, |_| false, self);
    }

    /// Whether IPv6 takes the hop of `other` as one more of this route.
    fn joins(&self, other: &Route) -> bool {
        [self, other].iter().all(|route| {
            route.kind == Kind::Unicast
                && route.gateway.is_some()
                && route.protocol != protocol::RA
                && route.nexthop() == 0
        })
    }

    /// The hop for `flow`, among those that are `usable` when there are
    /// several.
    fn choose(&self, flow: &Flow, usable: impl Fn(&Hop) -> bool) -> Option<Hop> {
        let bound = |oif: u32| flow.oif == 0 || oif == 0 || oif == flow.oif;
        let several = self.several();
        if several.is_empty() {
            return bound(self.oif).then(|| self.first_hop());
        }
        let fit = |hop: &&Hop| bound(hop.oif) && usable(hop);
        let total: u64 = several
            .iter()
            .filter(fit)
            .map(|h| u64::from(h.weight))
            .sum();
        let mut point = (u64::from(flow.hash) * total) >> 32;
        several.iter().filter(fit).find_map(|hop| {
            let weight = u64::from(hop.weight);
            if point < weight {
                return Some(*hop);
            }
            point -= weight;
            None
        })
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
    /// The route has as many hops as one may.
    Full,
}

/// What a delete names. Fields left `None` match any route, as Linux's
/// `fib_table_delete` treats unspecified fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selector {
    pub table: u32,
    pub dst: Prefix,
    pub tos: u8,
    pub kind: Option<Kind>,
    /// Of a route with several hops, IPv4 compares the first; IPv6 deletes
    /// the hop these name.
    pub gateway: Option<IpAddr>,
    pub oif: Option<u32>,
    /// Every hop, when several are given, with no interface for any.
    pub hops: Vec<Hop>,
    pub prefsrc: Option<IpAddr>,
    pub metric: Option<u32>,
    pub protocol: Option<u8>,
    pub scope: Option<u8>,
    /// Those that are not zero count.
    pub metrics: Metrics,
    /// The nexthop object it goes by.
    pub nexthop: Option<u32>,
}

impl Selector {
    /// A selector for every route to `dst` in `table`.
    pub fn new(table: u32, dst: Prefix) -> Selector {
        Selector {
            table,
            dst,
            tos: 0,
            kind: None,
            gateway: None,
            oif: None,
            hops: Vec::new(),
            prefsrc: None,
            metric: None,
            protocol: None,
            scope: None,
            metrics: Metrics::default(),
            nexthop: None,
        }
    }

    fn matches_hop(&self, hop: &Hop) -> bool {
        (self.gateway.is_none() || self.gateway == hop.gateway)
            && self.oif.is_none_or(|oif| oif == hop.oif)
    }

    pub fn matches(&self, route: &Route) -> bool {
        fn agrees<T: PartialEq>(wanted: Option<T>, value: T) -> bool {
            wanted.is_none_or(|wanted| wanted == value)
        }
        let same = |(wanted, hop): (&Hop, &Hop)| {
            (wanted.gateway.is_none() || wanted.gateway == hop.gateway)
                && (wanted.oif == 0 || wanted.oif == hop.oif)
        };
        let mut metrics = self.metrics.iter().zip(route.metrics());
        let several = route.several();
        let hops = if self.nexthop.is_some() {
            self.nexthop == Some(route.nexthop())
        } else if route.nexthop() != 0 {
            // IPv6 does not look at what else is said of the hop.
            let named = self.gateway.is_some() || self.oif.is_some() || !self.hops.is_empty();
            !named || self.dst.addr.is_ipv6()
        } else if !self.hops.is_empty() {
            self.hops.len() == several.len() && self.hops.iter().zip(several).all(same)
        } else if self.dst.addr.is_ipv4() {
            self.matches_hop(&route.first_hop())
        } else {
            route.hops().any(|hop| self.matches_hop(&hop))
        };
        route.table == self.table
            && route.dst == self.dst
            && route.tos == self.tos
            && hops
            && agrees(self.kind, route.kind)
            && (self.prefsrc.is_none() || self.prefsrc == route.prefsrc)
            && agrees(self.metric, route.metric)
            && agrees(self.protocol, route.protocol)
            && agrees(self.scope, route.scope)
            && metrics.all(|(&wanted, &metric)| wanted == 0 || wanted == metric)
    }
}

/// The routes of each prefix, in the order lookups try them.
type Routes = Trie<Pieces<Route>>;

#[derive(Clone)]
struct Table {
    id: u32,
    v4: Routes,
    v6: Routes,
}

impl Table {
    fn family(&self, v6: bool) -> &Routes {
        if v6 {
            &self.v6
        } else {
            &self.v4
        }
    }

    /// Offers `visit` the routes to each destination, in the order dumps list
    /// them, from those to `first` on, until it returns `false`. Returns
    /// whether it never did.
    fn lists<'a>(
        &'a self,
        v6: bool,
        first: Option<Prefix>,
        mut visit: impl FnMut(&'a Pieces<Route>) -> bool,
    ) -> bool {
        let first = first.map(Prefix::key);
        let from = first.map_or(0, |key| if v6 { key.last() } else { key.bits });
        let mut give = |key: Key, routes: &'a Pieces<Route>| {
            first.is_some_and(|first| listing(key, first, v6).is_lt()) || visit(routes)
        };
        // The prefixes that others go before which are still to come.
        let mut open: Vec<(Key, &Pieces<Route>)> = Vec::new();
        let goes_on = self.family(v6).walk(from, |key, routes| {
            let is_open = |last: Key| {
                if v6 {
                    last.holds(key)
                } else {
                    last.bits == key.bits
                }
            };
            while let Some((last, routes)) = open.pop_if(|(last, _)| !is_open(*last)) {
                if !give(last, routes) {
                    return false;
                }
            }
            open.push((key, routes));
            true
        });
        goes_on
            && open
                .into_iter()
                .rev()
                .all(|(key, routes)| give(key, routes))
    }
}

/// The order Linux lists a table in: IPv4 by address, of one address the
/// longest prefix first, and IPv6 each prefix after those inside it.
fn listing(one: Key, other: Key, v6: bool) -> Ordering {
    match (one.holds(other), other.holds(one)) {
        (true, true) => Ordering::Equal,
        (true, false) if v6 => Ordering::Greater,
        (false, true) if v6 => Ordering::Less,
        _ => (one.bits, Reverse(one.len)).cmp(&(other.bits, Reverse(other.len))),
    }
}

/// A place in the list of a table's routes: the one of those to `dst` that
/// `within` others come before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spot {
    pub dst: Prefix,
    pub within: usize,
}

/// Why a packet has no route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoRoute {
    /// Nothing leads there: `ENETUNREACH`.
    Network,
    /// An unreachable route: `EHOSTUNREACH`.
    Host,
    /// `EACCES`.
    Prohibited,
    /// To drop without a word: `EINVAL`.
    Blackhole,
}

impl From<Refusal> for NoRoute {
    fn from(refusal: Refusal) -> NoRoute {
        match refusal {
            Refusal::Unreachable => NoRoute::Network,
            Refusal::Blackhole => NoRoute::Blackhole,
            Refusal::Prohibit => NoRoute::Prohibited,
        }
    }
}

/// The way a packet takes.
#[derive(Clone, Copy, Debug)]
pub struct Found<'a> {
    pub route: &'a Route,
    pub hop: Hop,
    /// The source address it prefers.
    pub source: Option<IpAddr>,
    /// Where the nexthop object that the route names leads, if the route is
    /// still to follow that.
    leads: Option<&'a Leads>,
}

impl Found<'_> {
    /// Whether some hop of the route leaves by interface `oif`.
    pub fn passes(&self, oif: u32) -> bool {
        match self.leads {
            Some(Leads::Hops(hops)) => hops.iter().any(|hop| hop.oif == oif),
            Some(Leads::Blackhole) => false,
            None => self.route.passes(oif),
        }
    }

    /// Whether a nexthop object drops what the route gets.
    fn is_blackhole(&self) -> bool {
        match self.leads {
            Some(leads) => *leads == Leads::Blackhole,
            None => self.route.is_blackhole(),
        }
    }
}

/// Every table, and the rules that lead to them.
#[derive(Clone)]
pub struct Tables {
    /// By id.
    tables: Pieces<Table>,
    v4: Rules,
    v6: Rules,
    /// Some route was for a type of service, or had several hops.
    particular: bool,
    /// Some IPv4 route to this machine was not for an address it has.
    local: bool,
    /// What goes from the routes, if something does.
    leaving: Option<Arc<Leaving>>,
}

impl Default for Tables {
    fn default() -> Tables {
        Tables::new()
    }
}

impl Tables {
    /// No routes, and the rules there are at boot.
    pub fn new() -> Tables {
        Tables {
            tables: Pieces::new(),
            v4: Rules::new(false),
            v6: Rules::new(true),
            particular: false,
            local: false,
            leaving: None,
        }
    }

    /// Whether the addresses of this machine do not tell which IPv4 sources
    /// may be, so that the route to a source has to be looked at.
    pub fn decide_sources(&self) -> bool {
        self.local || self.v4.are_custom()
    }

    /// Whether a packet's destination, and the interface it is bound to, are
    /// all its route depends on, so that its other headers need no look.
    #[inline]
    pub fn by_destination(&self, v6: bool) -> bool {
        !self.particular && self.rules(v6).is_plain()
    }

    pub fn rules(&self, v6: bool) -> &Rules {
        if v6 {
            &self.v6
        } else {
            &self.v4
        }
    }

    pub fn rules_mut(&mut self, v6: bool) -> &mut Rules {
        if v6 {
            &mut self.v6
        } else {
            &mut self.v4
        }
    }

    fn table(&self, id: u32) -> Option<&Table> {
        let table = self.tables.seek(|table| table.id < id)?;
        (table.id == id).then_some(table)
    }

    /// Whether table `id` has routes.
    pub fn has_table(&self, id: u32) -> bool {
        self.table(id).is_some()
    }

    fn family_mut(&mut self, id: u32, v6: bool) -> &mut Routes {
        let at = self.tables.partition_point(|table| table.id < id);
        if self.tables.get(at).is_none_or(|table| table.id != id) {
            let table = Table {
                id,
                v4: Trie::default(),
                v6: Trie::default(),
            };
            self.tables.insert(at, table);
        }
        let table = &mut self.tables[at];
        if v6 {
            &mut table.v6
        } else {
            &mut table.v4
        }
    }

    /// The routes to `dst` alone in table `id`.
    fn at(&self, id: u32, dst: Prefix) -> &Pieces<Route> {
        const NONE: &Pieces<Route> = &Pieces::new();
        self.table(id)
            .and_then(|table| table.family(dst.addr.is_ipv6()).get(dst.key()))
            .unwrap_or(NONE)
    }

    /// Changes the routes to `dst` in table `id`, and forgets what is left
    /// empty.
    fn change<R>(
        &mut self,
        id: u32,
        dst: Prefix,
        change: impl FnOnce(&mut Pieces<Route>) -> R,
    ) -> R {
        let result = self.edit(id, dst, change);
        self.forget_empty_tables();
        result
    }

    fn forget_empty_tables(&mut self) {
        self.tables
            .retain(|table| !table.v4.is_empty() || !table.v6.is_empty());
    }

    /// [`Tables::change`], which may leave the table empty.
    fn edit<R>(&mut self, id: u32, dst: Prefix, change: impl FnOnce(&mut Pieces<Route>) -> R) -> R {
        let routes = self.family_mut(id, dst.addr.is_ipv6());
        let list = routes.entry(dst.key(), Pieces::new);
        let result = change(list);
        if list.is_empty() {
            routes.remove(dst.key());
            self.tables
                .retain(|table| !table.v4.is_empty() || !table.v6.is_empty());
        }
        result
    }

    /// The ids of the tables from `first` on, in their order.
    pub fn ids(&self, first: u32) -> impl Iterator<Item = u32> + '_ {
        let start = self.tables.partition_point(|table| table.id < first);
        self.tables.from(start).map(|table| table.id)
    }

    /// Offers `visit` the routes of a family in table `id`, in the order
    /// dumps list them, until it returns `false`: those behind `after`, or
    /// all of them. Returns whether there are no more.
    pub fn each(
        &self,
        id: u32,
        v6: bool,
        after: Option<Spot>,
        mut visit: impl FnMut(Spot, &Route) -> bool,
    ) -> bool {
        let Some(table) = self.table(id) else {
            return true;
        };
        table.lists(v6, after.map(|spot| spot.dst), |routes| {
            let dst = routes[0].dst;
            let after = after.filter(|spot| spot.dst == dst);
            let first = after.map_or(0, |spot| spot.within + 1);
            let mut rest = (first..).zip(routes.from(first));
            rest.all(|(within, route)| {
                let spot = Spot { dst, within };
                match &self.leaving {
                    Some(leaving) => leaving.show(route, |route| visit(spot, route)),
                    None => visit(spot, route),
                }
            })
        })
    }

    /// Offers `visit` the routes of all tables, which [are
    /// settled](Tables::are_settled), until it returns `false`. Returns whether
    /// that was all. Those to one prefix come in the order that lookups try them
    /// in, and the prefixes in one that is always the same. It takes no memory.
    pub fn walk(&self, mut visit: impl FnMut(&Route) -> bool) -> bool {
        self.tables.iter().all(|table| {
            let mut families = [&table.v4, &table.v6].into_iter();
            families.all(|routes| routes.walk(0, |_, routes| routes.iter().all(&mut visit)))
        })
    }

    /// Whether `selector` matches a route.
    pub fn has(&self, selector: &Selector) -> bool {
        let mut routes = self.at(selector.table, selector.dst).iter();
        routes.any(|route| selector.matches(route))
    }

    /// Adds `route` as Linux's `fib_table_insert` does for IPv4 and
    /// `fib6_add` for IPv6. Returns the route as it is in the table, which
    /// for IPv6 may have the hops of others too, or `None` when it was there
    /// and nothing changed.
    pub fn insert(&mut self, route: Route, flags: Insert) -> Result<Option<Route>, Error> {
        let v6 = route.dst.addr.is_ipv6();
        let (id, dst) = (route.table, route.dst);
        self.note(&route);
        let list = self.at(id, dst);
        let start = list.partition_point(|r| r.order() < route.order());
        let end = list.partition_point(|r| r.order() <= route.order());
        let same = || list.from(start).take(end - start);
        if start < end {
            if flags.exclusive {
                return Err(Error::Exists);
            }
            if flags.replace {
                // One of IPv6 replaces its like: a route that takes more hops
                // or one that does not.
                let like = |r: &Route| r.joins(r) == route.joins(&route);
                let at = same().position(|r| !v6 || like(r)).unwrap_or(0);
                if list[start + at] == route {
                    return Ok(None);
                }
                if !v6 && same().any(|held| *held == route) {
                    return Err(Error::Exists);
                }
                let inserted = route.clone();
                self.change(id, dst, |list| {
                    if list[start + at].preference() == route.preference() {
                        list[start + at] = route;
                    } else {
                        list.remove(start + at);
                        route.put_in(list);
                    }
                });
                return Ok(Some(inserted));
            }
            let known = |hop: Hop| {
                let own = same().filter(|route| route.nexthop() == 0);
                let mut known = own.flat_map(Route::hops);
                known.any(|k| (k.gateway, k.oif) == (hop.gateway, hop.oif))
            };
            let twice = match route.nexthop() {
                0 => route.hops().any(known),
                id => same().any(|route| route.nexthop() == id),
            };
            if same().any(|held| *held == route) || v6 && twice {
                return Err(Error::Exists);
            }
            let sibling = same().position(|r| v6 && r.joins(&route));
            if let Some(at) = sibling {
                let mut joined = list[start + at].clone();
                let hops: Vec<Hop> = joined.hops().chain(route.hops()).collect();
                if hops.len() > MOST_HOPS {
                    return Err(Error::Full);
                }
                joined.set_hops(&hops);
                let inserted = joined.clone();
                self.particular = true;
                self.change(id, dst, |list| list[start + at] = joined);
                return Ok(Some(inserted));
            }
        }
        if !flags.create {
            return Err(Error::NotFound);
        }
        let inserted = route.clone();
        self.change(id, dst, |list| match flags.append || v6 {
            true => route.put_in(list),
            false => list.insert(start, route),
        });
        Ok(Some(inserted))
    }

    /// Gives the first route `selector` matches `preference`. Returns the route
    /// if it had another.
    pub fn prefer(&mut self, selector: &Selector, preference: Preference) -> Option<Route> {
        let list = self.at(selector.table, selector.dst);
        let at = list.iter().position(|route| selector.matches(route))?;
        let mut route = list[at].clone();
        if route.preference() == preference {
            return None;
        }
        route.set_preference(preference);
        self.change(selector.table, selector.dst, |list| {
            list.remove(at);
            route.clone().put_in(list);
        });
        Some(route)
    }

    /// Whether no route is about to go or to change.
    pub fn are_settled(&self) -> bool {
        self.leaving.is_none()
    }

    /// Puts `route` behind those to its prefix that lookups try before it, or
    /// that they try as soon. So routes that are put back in the order that
    /// [`Tables::walk`] or [`Tables::each`] has them in are as they were: none
    /// joins another.
    pub fn put_back(&mut self, route: Route) {
        self.note(&route);
        let order = route.order();
        self.edit(route.table, route.dst, |list| {
            // The way there does not get longer with the list.
            list.insert_new(|held| held.order() <= order, |_| false, route);
        });
    }

    /// Notes what few routes have and lookups have to know of.
    fn note(&mut self, route: &Route) {
        // IPv6 makes one route with several hops of routes with one.
        self.particular |= route.tos != 0 || !route.several().is_empty();
        self.local |= route.dst.addr.is_ipv4()
            && route.kind == Kind::Local
            && route.protocol != protocol::KERNEL;
    }

    /// Removes the first route `selector` matches, or of an IPv6 route with
    /// several hops the one it names, and returns what went.
    pub fn delete(&mut self, selector: &Selector) -> Result<Route, Error> {
        let list = self.at(selector.table, selector.dst);
        let at = list
            .iter()
            .position(|route| selector.matches(route))
            .ok_or(Error::NotFound)?;
        let whole = list[at].nexthop() != 0;
        let named = selector.dst.addr.is_ipv6() && selector.gateway.is_some() && !whole;
        Ok(self.change(selector.table, selector.dst, |list| {
            let (gone, kept): (Vec<Hop>, Vec<Hop>) =
                list[at].hops().partition(|hop| selector.matches_hop(hop));
            if !named || kept.is_empty() {
                return list.remove(at);
            }
            let mut removed = list[at].clone();
            removed.set_hops(&gone);
            list[at].set_hops(&kept);
            removed
        }))
    }

    /// Offers `visit` the routes that name one of the nexthop objects `ids`,
    /// until it fails.
    pub fn each_by_nexthop<E>(
        &self,
        ids: &BTreeSet<u32>,
        mut visit: impl FnMut(&Route) -> Result<(), E>,
    ) -> Result<(), E> {
        for id in self.ids(0) {
            for v6 in [false, true] {
                let mut result = Ok(());
                self.each(id, v6, None, |_, route| {
                    if ids.contains(&route.nexthop()) {
                        result = visit(route);
                    }
                    result.is_ok()
                });
                result?;
            }
        }
        Ok(())
    }

    /// Removes the routes to `dst` in table `id` that `gone` picks, and returns
    /// them.
    pub fn take(&mut self, id: u32, dst: Prefix, gone: impl Fn(&Route) -> bool) -> Pieces<Route> {
        let taken: Pieces<Route> = (self.at(id, dst).iter())
            .filter(|route| gone(route))
            .cloned()
            .collect();
        if !taken.is_empty() {
            self.change(id, dst, |list| list.retain(|route| !gone(route)));
        }
        taken
    }

    /// The way `flow` goes over `route`, unless that is about to go.
    #[inline]
    fn way<'a>(
        &'a self,
        route: &'a Route,
        flow: &Flow,
        usable: impl Fn(&Hop) -> bool,
    ) -> Option<Found<'a>> {
        if let Some(leaving) = &self.leaving {
            return leaving.way(route, flow, usable);
        }
        let hop = route.choose(flow, usable)?;
        let source = route.prefsrc;
        Some(Found {
            route,
            hop,
            source,
            leads: None,
        })
    }

    /// The way `flow` goes: the tables its rules lead to in order, in each
    /// the longest prefix that has a route for it. An interface bound in the
    /// flow narrows the routes to those that leave by it or by none. Of a
    /// route with several hops, those count whose interface is `usable`.
    #[inline]
    pub fn lookup(&self, flow: &Flow, usable: impl Fn(u32) -> bool) -> Result<Found<'_>, NoRoute> {
        self.lookup_past(flow, usable, |_| false)
    }

    /// [`Tables::lookup`] that takes a hop which `is_dead` only if its table
    /// has no other route for the flow, not even one of a higher metric or to
    /// more destinations.
    #[inline]
    pub fn lookup_past(
        &self,
        flow: &Flow,
        usable: impl Fn(u32) -> bool,
        is_dead: impl Fn(&Hop) -> bool,
    ) -> Result<Found<'_>, NoRoute> {
        self.lookup_among(flow, |_| true, usable, is_dead)
    }

    /// `lookup_past` that passes over the routes that do not `count`.
    #[inline]
    fn lookup_among(
        &self,
        flow: &Flow,
        count: impl Fn(&Route) -> bool,
        usable: impl Fn(u32) -> bool,
        is_dead: impl Fn(&Hop) -> bool,
    ) -> Result<Found<'_>, NoRoute> {
        let v6 = flow.dst.is_ipv6();
        let bits = bits(flow.dst);
        let counts = |route: &Route| (route.tos == 0 || route.tos == flow.tos) && count(route);
        let found = self.rules(v6).find(flow, |id, suppress| {
            let routes = self.table(id)?.family(v6);
            let mut found = routes.find(bits, |list| {
                let mut routes = list.iter().filter(|route| counts(route));
                routes.find_map(|route| self.way(route, flow, |hop| usable(hop.oif)))
            })?;
            if is_dead(&found.hop) {
                let lives = |hop: &Hop| !is_dead(hop);
                let other = routes.find(bits, |list| {
                    let mut routes = list.iter().filter(|route| counts(route));
                    routes.find_map(|route| {
                        let way = self.way(route, flow, |hop| usable(hop.oif) && lives(hop));
                        way.filter(|found| lives(&found.hop))
                    })
                });
                found = other.unwrap_or(found);
            }
            let length = u32::from(found.route.dst.len);
            let counts = suppress.is_none_or(|most| length > most);
            (counts && found.route.kind != Kind::Throw).then_some(found)
        })?;
        if found.is_blackhole() {
            return Err(NoRoute::Blackhole);
        }
        match found.route.kind {
            Kind::Blackhole => Err(NoRoute::Blackhole),
            Kind::Unreachable => Err(NoRoute::Host),
            Kind::Prohibit => Err(NoRoute::Prohibited),
            _ => Ok(found),
        }
    }

    /// What the local table has `addr` as, such as an address of this
    /// machine or a broadcast one.
    #[inline]
    pub fn local(&self, addr: IpAddr, oif: Option<u32>) -> Option<Kind> {
        let table = self.table(table::LOCAL)?.family(addr.is_ipv6());
        table.find(bits(addr), |list| {
            let goes = |route| (self.leaving.as_ref()).is_some_and(|it| it.takes(route));
            list.iter()
                .find(|route| oif.is_none_or(|oif| route.oif == oif) && !goes(route))
                .map(|route| route.kind)
        })
    }

    /// The interface that has `addr`, an address of this machine.
    pub fn interface_of(&self, addr: IpAddr) -> Option<u32> {
        let table = self.table(table::LOCAL)?.family(addr.is_ipv6());
        table.find(bits(addr), |list| {
            list.iter()
                .find(|route| matches!(route.kind, Kind::Local | Kind::Anycast))
                .map(|route| route.oif)
        })
    }

    /// The route on whose link `gateway` is, for a route of table `id`,
    /// through `oif` unless zero. Linux refuses a gateway route without
    /// one. That table counts first and then the rules, but an IPv4 route
    /// of the main table goes by the rules alone. IPv4 passes over routes
    /// with a gateway of their own, so that one may lead by an address of
    /// this machine that it covers itself.
    pub fn on_link(&self, id: u32, gateway: IpAddr, oif: u32) -> Option<Found<'_>> {
        let v6 = gateway.is_ipv6();
        let flow = Flow {
            oif,
            ..Flow::to(gateway)
        };
        let near = |route: &Route| v6 || route.scope >= scope::LINK;
        let direct = |found: &Found| {
            found.hop.gateway.is_none() && matches!(found.route.kind, Kind::Unicast | Kind::Local)
        };
        let table = self.table(id).filter(|_| v6 || id != table::MAIN);
        let own = table.and_then(|table| {
            table.family(v6).find(bits(gateway), |list| {
                list.iter()
                    .filter(|route| near(route))
                    .find_map(|route| self.way(route, &flow, |_| true))
            })
        });
        own.filter(direct).or_else(|| {
            let found = self.lookup_among(&flow, near, |_| true, |_| false).ok();
            found.filter(direct)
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
            gateway,
            oif,
            metric,
            protocol: protocol::STATIC,
            scope: if gateway.is_some() {
                scope::UNIVERSE
            } else {
                scope::LINK
            },
            ..Route::new(table::MAIN, dst, Kind::Unicast)
        }
    }

    fn local(addr: IpAddr, oif: u32) -> Route {
        Route {
            oif,
            prefsrc: Some(addr),
            scope: scope::HOST,
            ..Route::new(table::LOCAL, prefix(addr, width(addr)), Kind::Local)
        }
    }

    fn hop(gateway: IpAddr, oif: u32, weight: u16) -> Hop {
        Hop {
            gateway: Some(gateway),
            oif,
            onlink: false,
            weight,
        }
    }

    /// The route a packet to `dst` takes, bound to `oif` unless zero.
    fn look(tables: &Tables, dst: IpAddr, oif: u32) -> Option<&Route> {
        let flow = Flow {
            oif,
            ..Flow::to(dst)
        };
        tables.lookup(&flow, |_| true).ok().map(|found| found.route)
    }

    /// Routes that would join, and those that lookups try as soon.
    #[test]
    fn routes_that_are_put_back_are_as_they_were() {
        let far = prefix(v6("2001:db8::"), 32);
        let near = prefix(v4(10, 0, 0, 0), 8);
        let by = |last: u16, oif| unicast(far, Some(v6(&alloc::format!("fe80::{last}"))), oif, 1);
        let mut two = by(1, 2);
        two.set_hops(&[hop(v6("fe80::1"), 2, 1), hop(v6("fe80::2"), 2, 1)]);
        let [older, newer] = [3, 2].map(|oif| unicast(near, None, oif, 0));
        let for_some = Route {
            tos: 0x10,
            ..unicast(near, None, 4, 7)
        };
        let routes = [
            for_some,
            older,
            newer,
            two,
            by(3, 3),
            local(v4(10, 0, 0, 1), 2),
        ];
        let back = |routes: &[Route]| {
            let mut tables = Tables::new();
            routes.iter().cloned().for_each(|it| tables.put_back(it));
            tables
        };
        let tables = back(&routes);
        assert!(!tables.by_destination(false) && !tables.decide_sources());
        let listed = all(&tables);
        assert_eq!(listed.len(), routes.len());
        let of_near: Vec<&Route> = listed.iter().filter(|it| it.dst == near).collect();
        assert_eq!(of_near, [&routes[0], &routes[1], &routes[2]]);
        assert_eq!(all(&back(&listed)), listed);
        let mut walked = Vec::new();
        let was_all = tables.walk(|route| {
            walked.push(route.clone());
            true
        });
        assert!(was_all && !tables.walk(|_| false));
        assert_eq!(walked.len(), routes.len());
        assert_eq!(all(&back(&walked)), listed);
        // Whatever the order, those that lookups try first come first.
        let turned: Vec<Route> = listed.iter().rev().cloned().collect();
        assert_eq!(
            all(&back(&turned))[0..2],
            [listed[0].clone(), listed[2].clone()]
        );

        let mut own = local(v4(10, 0, 0, 1), 2);
        own.protocol = protocol::STATIC;
        assert!(back(&[own]).decide_sources());
        assert!(back(&[by(1, 2)]).by_destination(true));
    }

    fn all(tables: &Tables) -> Vec<Route> {
        let mut all = Vec::new();
        for id in tables.ids(0) {
            for v6 in [false, true] {
                tables.each(id, v6, None, |_, route| {
                    all.push(route.clone());
                    true
                });
            }
        }
        all
    }

    /// Begins `sweep` and goes on until it is over.
    fn finish(tables: &mut Tables, sweep: Sweep) {
        tables.sweep(sweep);
        let mut budget = Budget {
            looks: usize::MAX,
            changes: usize::MAX,
        };
        assert!(tables.go_on(&mut budget, |_| {}));
    }

    /// The table udhcpc leaves on QEMU's user network.
    fn dhcp_table() -> Tables {
        let mut tables = Tables::new();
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
            tables.insert(route, Insert::ADD).unwrap();
        }
        tables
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
    fn custom_rules_and_local_routes_decide_sources() {
        let mut tables = dhcp_table();
        assert!(!tables.decide_sources());
        let added = Rule::new(100, Action::Lookup(table::MAIN));
        tables.rules_mut(true).add(added.clone());
        assert!(!tables.decide_sources());
        tables.rules_mut(false).add(added.clone());
        tables.rules_mut(false).remove(|rule| *rule == added);
        assert!(tables.decide_sources());

        let mut tables = dhcp_table();
        let route = Route {
            protocol: protocol::STATIC,
            ..local(v4(10, 0, 3, 1), 1)
        };
        tables.insert(route, Insert::ADD).unwrap();
        assert!(tables.decide_sources());
    }

    #[test]
    fn longest_prefix_then_local_first() {
        let mut tables = dhcp_table();
        let wide = unicast(prefix(v4(10, 0, 0, 0), 8), Some(v4(10, 0, 2, 3)), 2, 0);
        tables.insert(wide, Insert::ADD).unwrap();
        let via = |dst| look(&tables, dst, 0).map(|r| (r.kind, r.gateway));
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
        assert_eq!(look(&tables, v6("::1"), 0), None);
        assert_eq!(tables.local(v4(10, 0, 2, 15), None), Some(Kind::Local));
        assert_eq!(
            tables.local(v4(10, 0, 2, 255), Some(2)),
            Some(Kind::Broadcast)
        );
        assert_eq!(tables.local(v4(10, 0, 2, 255), Some(3)), None);
        assert_eq!(tables.local(v4(10, 0, 2, 3), None), None);
    }

    #[test]
    fn an_address_leads_to_the_interface_that_has_it() {
        let tables = dhcp_table();
        assert_eq!(tables.interface_of(v4(10, 0, 2, 15)), Some(2));
        assert_eq!(tables.interface_of(v4(127, 0, 0, 1)), Some(1));
        assert_eq!(tables.interface_of(v4(10, 0, 2, 255)), None);
        assert_eq!(tables.interface_of(v4(10, 0, 2, 3)), None);
    }

    #[test]
    fn ipv6_routes() {
        let mut tables = Tables::new();
        for route in [
            unicast(prefix(v6("::"), 0), Some(v6("fe80::2")), 2, 1024),
            unicast(prefix(v6("fec0::"), 64), None, 2, 256),
            unicast(prefix(v6("fe80::"), 64), None, 2, 256),
            local(v6("fec0::5054:ff:fe12:3456"), 2),
        ] {
            tables.insert(route, Insert::ADD).unwrap();
        }
        let gateway = |dst| look(&tables, dst, 0).map(|r| (r.kind, r.gateway));
        assert_eq!(
            gateway(v6("2001:db8::1")),
            Some((Kind::Unicast, Some(v6("fe80::2"))))
        );
        assert_eq!(gateway(v6("fec0::3")), Some((Kind::Unicast, None)));
        assert_eq!(
            gateway(v6("fec0::5054:ff:fe12:3456")),
            Some((Kind::Local, None))
        );
        assert_eq!(look(&tables, v4(1, 1, 1, 1), 0), None);
        // A prefix is listed after those inside it.
        let listed: Vec<_> = (all(&tables).iter())
            .filter(|route| route.table == table::MAIN)
            .map(|r| r.dst.addr)
            .collect();
        assert_eq!(listed, [v6("fe80::"), v6("fec0::"), v6("::")]);
    }

    #[test]
    fn a_list_goes_on_where_it_ended() {
        let mut state = 1u32;
        let mut random = || {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
            state >> 16
        };
        for six in [false, true] {
            let mut tables = Tables::new();
            for metric in 0..600 {
                // Few addresses, so that many prefixes are in others.
                let most = if six { 128 } else { 32 };
                let len = (random() % (most + 1)) as u8;
                let word = 0x0a00_0000 | (random() & 3) << 22 | random() & 7;
                let addr = match six {
                    true => IpAddr::V6((u128::from(word) << 96 | u128::from(random() & 7)).into()),
                    false => IpAddr::V4(word.into()),
                };
                let dst = Prefix::masked(addr, len).unwrap();
                let _ = tables.insert(unicast(dst, None, 2, metric), Insert::ADD);
            }
            let all = all(&tables);
            assert!(all.len() > 300);
            let order = |one: &Route, other: &Route| listing(one.dst.key(), other.dst.key(), six);
            assert!(all.is_sorted_by(|one, other| order(one, other) != Ordering::Greater));
            // A prefix has several.
            assert!(all.windows(2).any(|two| two[0].dst == two[1].dst));
            for most in [1, 7, 1000] {
                let (mut found, mut after) = (Vec::new(), None);
                loop {
                    let mut left = most;
                    let is_all = tables.each(table::MAIN, six, after, |spot, route| {
                        if left == 0 {
                            return false;
                        }
                        left -= 1;
                        after = Some(spot);
                        found.push(route.clone());
                        true
                    });
                    if is_all {
                        break;
                    }
                }
                assert_eq!(found, all);
            }
            assert_eq!(tables.ids(0).collect::<Vec<_>>(), [table::MAIN]);
            assert_eq!(tables.ids(table::LOCAL).next(), None);
        }
    }

    #[test]
    fn lowest_metric_then_first_inserted() {
        let mut tables = Tables::new();
        let default = prefix(v4(0, 0, 0, 0), 0);
        let a = unicast(default, Some(v4(10, 0, 2, 2)), 2, 100);
        let b = unicast(default, Some(v4(10, 0, 3, 2)), 3, 50);
        tables.insert(a.clone(), Insert::ADD).unwrap();
        tables.insert(b.clone(), Insert::ADD).unwrap();
        assert_eq!(look(&tables, v4(1, 1, 1, 1), 0), Some(&b));
        // A longer prefix wins over a lower metric.
        let subnet = unicast(prefix(v4(10, 0, 3, 0), 24), None, 3, 500);
        tables.insert(subnet.clone(), Insert::ADD).unwrap();
        assert_eq!(look(&tables, v4(10, 0, 3, 7), 0), Some(&subnet));
        // Bound to an interface: only its routes.
        assert_eq!(look(&tables, v4(1, 1, 1, 1), 2), Some(&a));
        assert_eq!(look(&tables, v4(1, 1, 1, 1), 9), None);

        // Of equal ones an append goes last, a plain create first.
        let c = unicast(default, Some(v4(10, 0, 4, 2)), 4, 50);
        tables.insert(c, Insert::APPEND).unwrap();
        assert_eq!(look(&tables, v4(1, 1, 1, 1), 0), Some(&b));
        let d = unicast(default, Some(v4(10, 0, 5, 2)), 5, 50);
        let create = Insert {
            create: true,
            ..Insert::default()
        };
        tables.insert(d.clone(), create).unwrap();
        assert_eq!(look(&tables, v4(1, 1, 1, 1), 0), Some(&d));
        // A route for a type of service comes before those for any.
        let voice = Route {
            tos: 0x10,
            ..unicast(default, Some(v4(10, 0, 6, 2)), 6, 900)
        };
        tables.insert(voice.clone(), Insert::ADD).unwrap();
        assert_eq!(look(&tables, v4(1, 1, 1, 1), 0), Some(&d));
        let flow = Flow {
            tos: 0x10,
            ..Flow::to(v4(1, 1, 1, 1))
        };
        assert_eq!(tables.lookup(&flow, |_| true).unwrap().route, &voice);
    }

    #[test]
    fn insert_flags() {
        let mut tables = Tables::new();
        let default = prefix(v4(0, 0, 0, 0), 0);
        let a = unicast(default, Some(v4(10, 0, 2, 2)), 2, 0);
        let b = unicast(default, Some(v4(10, 0, 2, 3)), 2, 0);
        // A replace without create finds nothing to replace.
        let replace_only = Insert {
            replace: true,
            ..Insert::default()
        };
        assert_eq!(tables.insert(a.clone(), replace_only), Err(Error::NotFound));
        tables.insert(a.clone(), Insert::ADD).unwrap();
        assert_eq!(tables.insert(b.clone(), Insert::ADD), Err(Error::Exists));
        assert_eq!(tables.insert(a.clone(), Insert::APPEND), Err(Error::Exists));
        assert_eq!(tables.insert(a.clone(), Insert::REPLACE), Ok(None));
        assert_eq!(
            tables.insert(b.clone(), Insert::REPLACE),
            Ok(Some(b.clone()))
        );
        assert_eq!(all(&tables), vec![b.clone()]);
        // A replace with what is there, but not first.
        tables.insert(a.clone(), Insert::APPEND).unwrap();
        assert_eq!(
            tables.insert(a.clone(), Insert::REPLACE),
            Err(Error::Exists)
        );
        // Another metric is another route.
        let other = Route {
            metric: 10,
            ..a.clone()
        };
        tables.insert(other, Insert::ADD).unwrap();
        assert_eq!(all(&tables).len(), 3);
    }

    #[test]
    fn delete_matches_what_is_given() {
        let mut tables = dhcp_table();
        let default = prefix(v4(0, 0, 0, 0), 0);
        let mut other = unicast(default, Some(v4(10, 0, 2, 3)), 2, 0);
        other.protocol = protocol::DHCP;
        tables.insert(other.clone(), Insert::APPEND).unwrap();
        let mut selector = Selector::new(table::MAIN, default);
        selector.gateway = Some(v4(10, 0, 2, 9));
        assert_eq!(tables.delete(&selector), Err(Error::NotFound));
        selector.gateway = None;
        selector.protocol = Some(protocol::DHCP);
        assert_eq!(tables.delete(&selector), Ok(other));
        // Unspecified fields match: the first default route goes.
        let removed = tables.delete(&Selector::new(table::MAIN, default)).unwrap();
        assert_eq!(removed.gateway, Some(v4(10, 0, 2, 2)));
        assert_eq!(look(&tables, v4(1, 1, 1, 1), 0), None);
        // The table must match too.
        let host = prefix(v4(10, 0, 2, 15), 32);
        assert_eq!(
            tables.delete(&Selector::new(table::MAIN, host)),
            Err(Error::NotFound)
        );
        assert!(tables.delete(&Selector::new(table::LOCAL, host)).is_ok());
        let gone = |route: &Route| route.oif == 2;
        let taken: Vec<Route> = (all(&tables).iter())
            .flat_map(|route| {
                let taken = tables.take(route.table, route.dst, gone);
                taken.iter().cloned().collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(taken.len(), 2);
        assert_eq!(all(&tables).len(), 1);
        assert!(!tables.has_table(table::MAIN));
    }

    #[test]
    fn refusals_and_throw() {
        let mut tables = dhcp_table();
        for (kind, net, error) in [
            (Kind::Unreachable, 168, NoRoute::Host),
            (Kind::Blackhole, 169, NoRoute::Blackhole),
            (Kind::Prohibit, 170, NoRoute::Prohibited),
        ] {
            let refused = Route::new(table::MAIN, prefix(v4(192, net, 0, 0), 16), kind);
            tables.insert(refused, Insert::ADD).unwrap();
            for oif in [0, 2] {
                let flow = Flow {
                    oif,
                    ..Flow::to(v4(192, net, 1, 1))
                };
                assert_eq!(tables.lookup(&flow, |_| true).err(), Some(error));
            }
        }
        // A throw route in local hands the lookup on to main.
        let thrown = prefix(v4(10, 0, 2, 0), 24);
        let throw = Route::new(table::LOCAL, thrown, Kind::Throw);
        tables.insert(throw, Insert::ADD).unwrap();
        let found = look(&tables, v4(10, 0, 2, 7), 0).unwrap();
        assert_eq!((found.table, found.kind), (table::MAIN, Kind::Unicast));
        // One in main ends the lookup there, with a shorter prefix or not.
        let thrown = Route::new(table::MAIN, prefix(v4(7, 0, 0, 0), 8), Kind::Throw);
        tables.insert(thrown, Insert::ADD).unwrap();
        assert_eq!(look(&tables, v4(7, 0, 0, 1), 0), None);
    }

    #[test]
    fn rules_choose_the_table() {
        let mut tables = dhcp_table();
        let default = prefix(v4(0, 0, 0, 0), 0);
        let tunnel = Route {
            table: 52,
            ..unicast(default, None, 7, 0)
        };
        tables.insert(tunnel, Insert::ADD).unwrap();
        assert_eq!(look(&tables, v4(1, 1, 1, 1), 0).unwrap().oif, 2);
        // What has a route in main but the default one takes it, and the
        // rest the table, except for marked packets: as wg-quick does.
        let rules = tables.rules_mut(false);
        rules.add(Rule {
            suppress_prefix: Some(0),
            ..Rule::new(100, Action::Lookup(table::MAIN))
        });
        rules.add(Rule {
            mark: 0x80000,
            mask: 0xff0000,
            invert: true,
            ..Rule::new(101, Action::Lookup(52))
        });
        assert_eq!(look(&tables, v4(1, 1, 1, 1), 0).unwrap().oif, 7);
        assert_eq!(look(&tables, v4(10, 0, 2, 9), 0).unwrap().oif, 2);
        let marked = Flow {
            mark: 0x80001,
            ..Flow::to(v4(1, 1, 1, 1))
        };
        assert_eq!(tables.lookup(&marked, |_| true).unwrap().route.oif, 2);
    }

    #[test]
    fn hops_share_by_weight_among_usable_ones() {
        let mut tables = Tables::new();
        let mut route = unicast(prefix(v4(0, 0, 0, 0), 0), None, 0, 0);
        let hops = [
            hop(v4(10, 0, 2, 2), 2, 1),
            hop(v4(10, 0, 3, 2), 3, 3),
            hop(v4(10, 0, 4, 2), 4, 4),
        ];
        route.set_hops(&hops);
        assert_eq!((route.oif, route.gateway), (2, hops[0].gateway));
        tables.insert(route.clone(), Insert::ADD).unwrap();
        let share = |oif: u32, up: &[u32]| {
            let mut counts = [0u32; 5];
            for n in 0..8000u32 {
                let flow = Flow {
                    oif,
                    hash: n.wrapping_mul(u32::MAX / 8000),
                    ..Flow::to(v4(1, 1, 1, 1))
                };
                if let Ok(found) = tables.lookup(&flow, |oif| up.contains(&oif)) {
                    counts[found.hop.oif as usize] += 1;
                }
            }
            counts.map(|count| (count + 50) / 100)
        };
        assert_eq!(share(0, &[2, 3, 4]), [0, 0, 10, 30, 40]);
        assert_eq!(share(0, &[2, 3]), [0, 0, 20, 60, 0]);
        assert_eq!(share(3, &[2, 3, 4]), [0, 0, 0, 80, 0]);
        assert_eq!(share(0, &[]), [0; 5]);
        finish(&mut tables, Sweep::Hops { oif: 3, v6: true });
        assert_eq!(all(&tables)[0].several(), hops);
        finish(&mut tables, Sweep::Hops { oif: 3, v6: false });
        assert_eq!(all(&tables)[0].several(), [hops[0], hops[2]]);
        finish(&mut tables, Sweep::Hops { oif: 2, v6: false });
        let last = &all(&tables)[0];
        assert_eq!((last.oif, last.several().len(), &last.extra), (4, 0, &None));
        finish(&mut tables, Sweep::Hops { oif: 4, v6: false });
        assert_eq!(all(&tables).len(), 1);
    }

    #[test]
    fn ipv6_routes_of_one_metric_join() {
        let mut tables = Tables::new();
        let dst = prefix(v6("fd00::"), 8);
        let a = unicast(dst, Some(v6("fe80::a")), 2, 1024);
        let b = unicast(dst, Some(v6("fe80::b")), 3, 1024);
        tables.insert(a.clone(), Insert::ADD).unwrap();
        assert_eq!(tables.insert(b.clone(), Insert::ADD), Err(Error::Exists));
        let joined = tables.insert(b.clone(), Insert::APPEND).unwrap().unwrap();
        assert_eq!(joined.several().len(), 2);
        assert_eq!(tables.insert(b, Insert::APPEND), Err(Error::Exists));
        assert_eq!(all(&tables), [joined]);
        // A delete that names a hop takes that one.
        let mut selector = Selector::new(table::MAIN, dst);
        selector.gateway = a.gateway;
        assert_eq!(tables.delete(&selector).unwrap().oif, 2);
        assert_eq!(all(&tables)[0].oif, 3);
        assert_eq!(tables.delete(&selector), Err(Error::NotFound));
        // One on the link stays a route of its own.
        let direct = unicast(dst, None, 4, 1024);
        tables.insert(direct.clone(), Insert::APPEND).unwrap();
        assert_eq!(all(&tables).len(), 2);
        // Each replaces its like, whichever comes first.
        let c = unicast(dst, Some(v6("fe80::c")), 2, 1024);
        let other = unicast(dst, None, 5, 1024);
        tables.insert(c.clone(), Insert::REPLACE).unwrap();
        assert_eq!(all(&tables), [c.clone(), direct]);
        tables.insert(other.clone(), Insert::REPLACE).unwrap();
        assert_eq!(all(&tables), [c, other]);
    }

    #[test]
    fn ipv6_routers_go_by_their_preference() {
        use Preference::*;
        let mut tables = Tables::new();
        let any = prefix(v6("::"), 0);
        let by = |oif: u32, metric, preference| {
            let mut route = unicast(any, Some(v6("fe80::1")), oif, metric);
            route.protocol = protocol::RA;
            route.set_preference(preference);
            route
        };
        let oifs = |tables: &Tables| -> Vec<u32> { all(tables).iter().map(|r| r.oif).collect() };
        for (oif, metric, preference) in [
            (2, 1024, Medium),
            (3, 1024, Low),
            (4, 1024, High),
            (5, 1024, Medium),
            (6, 512, Low),
        ] {
            let route = by(oif, metric, preference);
            tables.insert(route, Insert::APPEND).unwrap();
        }
        assert_eq!(oifs(&tables), [6, 4, 2, 5, 3]);
        assert_eq!(look(&tables, v6("2001:db8::1"), 0).unwrap().oif, 6);

        let like = |oif| {
            let mut selector = Selector::new(table::MAIN, any);
            selector.oif = Some(oif);
            selector
        };
        assert_eq!(tables.prefer(&like(3), Low), None);
        assert_eq!(tables.prefer(&like(3), High), Some(by(3, 1024, High)));
        assert_eq!(tables.prefer(&like(4), Medium), Some(by(4, 1024, Medium)));
        assert_eq!(oifs(&tables), [6, 3, 2, 5, 4]);
        assert_eq!(tables.prefer(&like(7), High), None);

        // The first of its metric gives its place to another.
        let other = by(7, 1024, Low);
        tables.insert(other, Insert::REPLACE).unwrap();
        assert_eq!(oifs(&tables), [6, 2, 5, 4, 7]);
    }

    #[test]
    fn a_dead_router_comes_last() {
        let mut tables = Tables::new();
        let (any, far) = (prefix(v6("::"), 0), prefix(v6("2001:db8::"), 32));
        let to = v6("2001:db8::1");
        let mut own = unicast(far, Some(v6("fe80::5")), 5, 1);
        own.table = 7;
        let mut several = unicast(far, Some(v6("fe80::1")), 1, 1024);
        several.set_hops(&[1, 2].map(|n| hop(v6(&alloc::format!("fe80::{n}")), n, 1)));
        for route in [
            several,
            unicast(far, Some(v6("fe80::3")), 3, 2048),
            unicast(any, Some(v6("fe80::4")), 4, 1024),
            own,
        ] {
            tables.insert(route, Insert::ADD).unwrap();
        }
        let by = |tables: &Tables, hash, dead: &[u32]| {
            let flow = Flow {
                hash,
                ..Flow::to(to)
            };
            let found = tables.lookup_past(&flow, |_| true, |hop| dead.contains(&hop.oif));
            found.unwrap().hop.oif
        };
        assert_eq!([0, u32::MAX].map(|hash| by(&tables, hash, &[])), [1, 2]);
        assert_eq!([0, u32::MAX].map(|hash| by(&tables, hash, &[1])), [2, 2]);
        assert_eq!(by(&tables, 0, &[1, 2]), 3);
        assert_eq!(by(&tables, 0, &[1, 2, 3]), 4);
        assert_eq!(by(&tables, 0, &[1, 2, 3, 4]), 1);
        // A table that leads there by a dead router alone is still the one.
        let rule = Rule::new(1, Action::Lookup(7));
        tables.rules_mut(true).add(rule);
        assert_eq!(by(&tables, 0, &[5]), 5);
    }

    #[test]
    fn ipv6_routes_lose_a_source_and_stay() {
        let mut tables = Tables::new();
        let dst = prefix(v6("fd00::"), 8);
        let from = |source: IpAddr, metric| Route {
            prefsrc: Some(source),
            ..unicast(dst, Some(v6("fe80::a")), 2, metric)
        };
        let (gone, kept) = (v6("fd01::1"), v6("fd01::2"));
        let v4_source = v4(10, 0, 0, 1);
        let v4_route = Route {
            prefsrc: Some(v4_source),
            ..unicast(prefix(v4(10, 0, 0, 0), 8), None, 2, 0)
        };
        for route in [from(gone, 1), from(kept, 2), from(gone, 3), v4_route] {
            tables.insert(route, Insert::ADD).unwrap();
        }
        let lost = Arc::new([gone, v4_source].into());
        finish(&mut tables, Sweep::Sources(lost));
        let sources: Vec<_> = all(&tables).iter().map(|route| route.prefsrc).collect();
        assert_eq!(sources, [Some(v4_source), None, Some(kept), None]);
    }

    /// Has the routes follow nexthop `id`, or go with it, and returns what is
    /// told of that.
    fn follow(tables: &mut Tables, id: u32, leads: Option<Leads>) -> Vec<News> {
        let mut told = Vec::new();
        tables.sweep(Sweep::Nexthops {
            leads: Arc::new([(id, leads)].into()),
            loopback: 1,
            is_told: true,
        });
        let mut budget = Budget {
            looks: usize::MAX,
            changes: usize::MAX,
        };
        assert!(tables.go_on(&mut budget, |news| told.push(news)));
        told
    }

    #[test]
    fn routes_follow_their_nexthop() {
        for six in [false, true] {
            let mut tables = Tables::new();
            let (dst, to) = match six {
                false => (prefix(v4(10, 0, 0, 0), 8), v4(10, 1, 1, 1)),
                true => (prefix(v6("fd00::"), 8), v6("fd00::1")),
            };
            let by = |id: u32, oif: u32| {
                let mut route = unicast(dst, None, 0, 1024);
                route.follow(id, &Leads::Hops([hop(to, oif, 1)].into()), 1);
                route
            };
            tables.insert(by(7, 2), Insert::ADD).unwrap();
            let same = tables.insert(by(7, 2), Insert::APPEND);
            assert_eq!(same, Err(Error::Exists));
            // One with a hop of its own stays apart from it.
            let own = unicast(dst, Some(to), 3, 1024);
            tables.insert(own.clone(), Insert::APPEND).unwrap();
            assert_eq!(all(&tables).len(), 2);
            let leads = Leads::Hops([hop(to, 5, 1)].into());
            let changed = follow(&mut tables, 7, Some(leads));
            assert_eq!(changed, [News::Changed(by(7, 5))]);
            let hole = Some(Leads::Blackhole);
            assert!(follow(&mut tables, 8, hole.clone()).is_empty());
            let mut selector = Selector::new(table::MAIN, dst);
            selector.nexthop = Some(8);
            assert_eq!(tables.delete(&selector), Err(Error::NotFound));
            selector.nexthop = None;
            selector.oif = Some(3);
            if !six {
                assert_eq!(tables.delete(&selector), Ok(own));
            } else {
                let taken = tables.take(table::MAIN, dst, |route| *route == own);
                assert!(taken.iter().eq([&own]));
            }

            let flow = Flow::to(to);
            assert_eq!(tables.lookup(&flow, |_| true).unwrap().hop.oif, 5);
            follow(&mut tables, 7, hole);
            let refused = tables.lookup(&flow, |_| true).err();
            assert_eq!(refused, Some(NoRoute::Blackhole));
            assert!(all(&tables)[0].is_blackhole());
            // Linux says nothing of an IPv4 route that goes with its nexthop.
            let gone = follow(&mut tables, 7, None);
            assert_eq!(gone.len(), usize::from(six));
            assert!(all(&tables).is_empty());
        }
    }

    #[test]
    fn routes_share_the_hops_of_their_nexthop() {
        let hops = |oif| Leads::Hops([2, 3].map(|n| hop(v4(10, 1, 1, n), oif, 1)).into());
        let (first, second) = (hops(2), hops(3));
        let mut tables = Tables::new();
        for n in 0..4 {
            let mut route = unicast(prefix(v4(10, n / 2, 0, 0), 16), None, 0, n.into());
            route.follow(7, &first, 1);
            tables.insert(route, Insert::ADD).unwrap();
        }
        let shared = |tables: &Tables, leads: &Leads| {
            let Leads::Hops(hops) = leads else {
                return false;
            };
            let routes = all(tables);
            routes.len() == 4 && routes.iter().all(|r| core::ptr::eq(r.several(), &**hops))
        };
        assert!(shared(&tables, &first));
        assert_eq!(follow(&mut tables, 7, Some(second.clone())).len(), 4);
        assert!(shared(&tables, &second));
    }

    #[test]
    fn dump_order_does_not_depend_on_insertion() {
        let mut tables = dhcp_table();
        let wide = unicast(prefix(v4(10, 0, 0, 0), 8), None, 2, 0);
        tables.insert(wide, Insert::ADD).unwrap();
        let narrow = unicast(prefix(v4(10, 0, 0, 0), 24), None, 2, 0);
        tables.insert(narrow, Insert::ADD).unwrap();
        let routes = all(&tables);
        let mut reversed = Tables::new();
        for route in routes.iter().rev() {
            reversed.insert(route.clone(), Insert::ADD).unwrap();
        }
        assert_eq!(all(&reversed), routes);
        assert_eq!(routes[0].table, table::MAIN);
        let lengths: Vec<u8> = routes[..4].iter().map(|r| r.dst.len).collect();
        assert_eq!(lengths, [0, 24, 8, 24]);
    }

    #[test]
    fn gateways_must_be_on_link() {
        let mut tables = dhcp_table();
        let on_link = |tables: &Tables, id, gateway, oif| {
            tables.on_link(id, gateway, oif).map(|found| found.hop.oif)
        };
        assert_eq!(on_link(&tables, table::MAIN, v4(10, 0, 2, 2), 2), Some(2));
        assert_eq!(on_link(&tables, table::MAIN, v4(10, 0, 2, 2), 0), Some(2));
        assert_eq!(on_link(&tables, table::MAIN, v4(10, 0, 2, 2), 3), None);
        assert_eq!(on_link(&tables, table::MAIN, v4(8, 8, 8, 8), 2), None);
        // A route of the same table counts first.
        let own = Route {
            table: 9,
            ..unicast(prefix(v4(8, 8, 8, 8), 32), None, 3, 0)
        };
        tables.insert(own, Insert::ADD).unwrap();
        assert_eq!(on_link(&tables, 9, v4(8, 8, 8, 8), 3), Some(3));
        assert_eq!(on_link(&tables, 9, v4(10, 0, 2, 2), 2), Some(2));
        // One of it that leads further leaves the word to the others.
        for (dst, gateway) in [
            (prefix(v4(0, 0, 0, 0), 0), v4(8, 8, 8, 8)),
            (prefix(v6("::"), 0), v6("fe80::1")),
        ] {
            let further = Route {
                table: 9,
                ..unicast(dst, Some(gateway), 3, 0)
            };
            tables.insert(further, Insert::ADD).unwrap();
        }
        tables
            .insert(unicast(prefix(v6("fd00::"), 64), None, 2, 256), Insert::ADD)
            .unwrap();
        assert_eq!(on_link(&tables, 9, v4(10, 0, 2, 2), 0), Some(2));
        assert_eq!(on_link(&tables, 9, v6("fd00::2"), 0), Some(2));
        // A route that covers its own gateway is no way to it, in any table.
        for id in [table::MAIN, 9] {
            let around = Route {
                table: id,
                ..unicast(prefix(v4(10, 0, 2, 0), 28), Some(v4(10, 0, 2, 15)), 2, 0)
            };
            tables.insert(around, Insert::ADD).unwrap();
        }
        for id in [table::MAIN, 9] {
            assert_eq!(on_link(&tables, id, v4(10, 0, 2, 15), 2), Some(2));
            assert_eq!(on_link(&tables, id, v4(10, 0, 2, 2), 2), Some(2));
        }
        assert_eq!(on_link(&tables, table::MAIN, v4(10, 0, 2, 255), 2), None);
        // A route of IPv6 with a gateway hides the wider ones of its table.
        let link = unicast(prefix(v6("fd00::"), 64), None, 2, 1024);
        let around = unicast(prefix(v6("fd00::"), 96), Some(v6("fd00::1")), 2, 1024);
        tables.insert(link, Insert::ADD).unwrap();
        assert_eq!(on_link(&tables, 9, v6("fd00::1"), 2), Some(2));
        tables.insert(around, Insert::ADD).unwrap();
        assert_eq!(on_link(&tables, table::MAIN, v6("fd00::1"), 2), None);
    }

    /// Lookups among as many routes as a full table of a small provider has,
    /// beside lookups among a handful: `cargo test --release -p net --
    /// --ignored --nocapture lookup_speed`.
    #[test]
    #[ignore]
    fn lookup_speed() {
        use std::{hint::black_box, println, time::Instant};
        let mut state = 1u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u32
        };
        for count in [3, 1000, 10_000, 100_000] {
            let mut tables = dhcp_table();
            let started = Instant::now();
            for n in 0..count {
                let len = 12 + (random() % 17) as u8;
                let dst = Prefix::masked(IpAddr::V4(random().into()), len).unwrap();
                let route = Route {
                    table: if n % 2 == 0 {
                        table::MAIN
                    } else {
                        1000 + n % 4
                    },
                    ..unicast(dst, Some(v4(10, 0, 2, 3)), 2, 0)
                };
                let _ = tables.insert(route, Insert::REPLACE);
            }
            let inserted = started.elapsed();
            for rules in [0, 4] {
                for n in 0..rules {
                    let rule = Rule {
                        mark: 1,
                        mask: 1,
                        ..Rule::new(100 + n, Action::Lookup(1000 + n))
                    };
                    tables.rules_mut(false).add(rule);
                }
                let flows: Vec<Flow> = (0..4096)
                    .map(|_| Flow {
                        mark: 1,
                        ..Flow::to(IpAddr::V4(random().into()))
                    })
                    .collect();
                let started = Instant::now();
                const ROUNDS: u32 = 500;
                for _ in 0..ROUNDS {
                    for flow in &flows {
                        let _ = black_box(tables.lookup(black_box(flow), |_| true));
                    }
                }
                let each = started.elapsed() / ROUNDS / flows.len() as u32;
                println!(
                    "{count} routes, {rules} rules: {each:?} a lookup, {:?} an insert",
                    inserted / count
                );
            }
        }
    }
}
