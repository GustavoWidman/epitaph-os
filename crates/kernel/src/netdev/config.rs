//! The configuration of every interface: its flags and MTU, its addresses,
//! and the routing table they make.
//!
//! Every packet reads the configuration and few calls change it, so it is
//! an immutable snapshot that [`Published`] gives each CPU a copy of. A
//! writer builds the next snapshot from the last one in a [`Draft`].
//!
//! The changes a draft makes follow Linux's side effects: an IPv4 address
//! brings its local, prefix and broadcast routes, an interface going down
//! loses its routes and IPv6 addresses and gets them back when it comes up,
//! and `lo` comes up with 127.0.0.1/8 and ::1. Each change is announced
//! through [`announce`] once it is published, in the order the changes were
//! made.

mod dad;
pub mod record;
pub mod start;
mod temporary;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, LinkedList, VecDeque},
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::{
    mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use abi::Errno;
use net::{
    conf::{Shared, Values4, Values6, Whose, V4, V6},
    nexthop::{self, Leads, Nexthop, Nexthops},
    pieces::{Edit, Pieces},
    route::{
        self, protocol, rtax, scope, table, Budget, Flow, Found, Hop, Insert, Kind as RouteKind,
        News, NoRoute, Prefix, Route, Rule, Selector, Sweep,
    },
    slaac,
    source::{Candidate, Preferences},
    wire::{
        ethernet::Mac,
        ndp::{Nonce, RouterAdvert},
    },
};

use super::{
    above::{self, Following},
    flags, neighbor,
    tunnel::{Flavor, Tunnel},
    wireguard::{self, Wireguard},
    Interface, Kind, Name, Port, What, LOOPBACK,
};
use crate::{
    inet,
    namespace::Net,
    process::work::{self, By, Work},
    sched::{
        self,
        timer::{self, Expiry, TimerKey},
    },
    sync::{check_unlocked, IrqSpinLock, Mutex, Published, Publisher},
    time,
};

/// The `IFA_F_*` flags of an address.
pub mod address_flags {
    pub const SECONDARY: u32 = 0x01;
    pub const TEMPORARY: u32 = SECONDARY;
    pub const HOMEADDRESS: u32 = 0x10;
    pub const STABLE_PRIVACY: u32 = 0x800;
    pub const MANAGETEMPADDR: u32 = 0x100;
    pub const OPTIMISTIC: u32 = 0x04;
    pub const DADFAILED: u32 = 0x08;
    pub const TENTATIVE: u32 = 0x40;
    pub const NODAD: u32 = 0x02;
    pub const DEPRECATED: u32 = 0x20;
    pub const PERMANENT: u32 = 0x80;
    /// The address brings no route to its prefix.
    pub const NOPREFIXROUTE: u32 = 0x200;
}

/// Who made an address, `IFA_PROTO`; zero for an administrator.
pub mod address_protocol {
    pub const LOOPBACK: u8 = 1;
    pub const ROUTER: u8 = 2;
    pub const LINK_LOCAL: u8 = 3;
}

/// The metric of the IPv6 prefix routes the kernel adds, and of a default
/// route a router advertises, as Linux has them.
pub const V6_PREFIX_METRIC: u32 = 256;
pub const V6_ROUTER_METRIC: u32 = 1024;
#[cfg(feature = "ktest")]
pub use net::conf::MAX_ADVERTISED_ADDRESSES;
/// Limit the routes a station can install with advertisements.
pub const MAX_ADVERTISED_ROUTES: usize = 32;

/// The number between `front` and `back` in `name`, as `%d` writes it.
fn number_in(name: &[u8], front: &[u8], back: &[u8]) -> Option<usize> {
    let digits = name.strip_prefix(front)?.strip_suffix(back)?;
    let is_plain = digits.iter().all(u8::is_ascii_digit);
    let is_plain = is_plain && (digits == b"0" || !digits.starts_with(b"0"));
    let number = core::str::from_utf8(digits).ok()?;
    number.parse().ok().filter(|_| is_plain)
}

/// Whether nobody may give an interface this name, for what is in it.
fn is_odd(name: &[u8]) -> bool {
    let odd = |byte: &u8| matches!(byte, b'/' | b':') || byte.is_ascii_whitespace();
    name.iter().any(odd) || matches!(name, b"." | b"..")
}

/// Linux's default `txqueuelen`, and its `IFALIASZ`.
pub const QUEUE_LEN: u32 = 1000;
pub const MOST_ALIAS: usize = 256;

#[derive(Clone, Copy)]
struct Secret(Ipv6Addr);

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret")
    }
}

/// A link as configured.
#[derive(Clone, Debug)]
pub struct Link {
    pub interface: Arc<Interface>,
    /// The flags an administrator set: `IFF_UP`, `IFF_PROMISC`,
    /// `IFF_ALLMULTI`.
    pub flags: u32,
    pub mtu: usize,
    /// How many ask for every frame on the link, for every multicast
    /// frame, and for the frames of another unicast address: packet
    /// sockets, and the administrator's `IFF_PROMISC` and `IFF_ALLMULTI`.
    pub promiscuity: u32,
    pub all_multicast: u32,
    /// The multicast addresses that packet sockets and `SIOCADDMULTI` ask
    /// for, and how many times.
    pub multicast: Vec<(Mac, u32)>,
    /// Those of `SIOCADDMULTI`, which asks for each once.
    pub global_multicast: Vec<Mac>,
    pub unicast: u32,
    /// The index of the bridge it is a port of, zero for none.
    pub master: u32,
    /// The number programs tell many links by, `ip link set group`.
    pub group: u32,
    /// What an administrator calls it at length, `ip link set alias`.
    pub alias: Arc<[u8]>,
    /// `txqueuelen`, for who reads it: frames queue nowhere here.
    pub queue_len: u32,
    /// Its settings under `net.ipv4.conf` and `net.ipv6.conf`.
    pub conf4: Values4,
    pub conf6: Values6,
    desync: Option<u32>,
    secret: Option<Secret>,
}

/// What a packet socket asks a link to receive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership {
    Promiscuous,
    AllMulticast,
    /// The frames of one multicast address.
    Multicast(Mac),
    /// The frames of another unicast address, which a card here receives
    /// by receiving every frame.
    Unicast,
}

impl PartialEq for Link {
    /// Whether both are the same interface, configured alike.
    fn eq(&self, other: &Link) -> bool {
        Arc::ptr_eq(&self.interface, &other.interface)
            && (self.flags, self.mtu) == (other.flags, other.mtu)
            && (self.master, self.group) == (other.master, other.group)
            && (&self.alias, self.queue_len) == (&other.alias, other.queue_len)
    }
}

impl Eq for Link {}

impl Link {
    /// A link that is down and that nobody asked anything of.
    pub fn new(interface: Arc<Interface>, mtu: usize) -> Link {
        Link {
            secret: None,
            flags: match interface.what() {
                _ if interface.kind == Kind::Loopback => 0,
                What::Dummy => flags::NOARP,
                What::Tunnel(_) if interface.kind == Kind::Bare => 0,
                What::Wireguard(_) => 0,
                _ => flags::MULTICAST,
            },
            interface,
            mtu,
            promiscuity: 0,
            all_multicast: 0,
            multicast: Vec::new(),
            global_multicast: Vec::new(),
            unicast: 0,
            master: 0,
            group: 0,
            alias: Arc::new([]),
            queue_len: QUEUE_LEN,
            conf4: Shared::<Values4>::default().of_new(),
            desync: None,
            conf6: Shared::<Values6>::default().of_new(),
        }
    }

    /// Gives the link, which is new, the settings that new ones have in
    /// `config`.
    fn take_settings(&mut self, config: &Config) {
        self.conf4 = config.conf4.of_new();
        self.conf6 = config.conf6.of_new();
        self.conf6.set(V6::Mtu, self.mtu as i32);
        self.secret = config.default_secret;
        if self.secret.is_some() {
            self.conf6.set(V6::AddrGenMode, 2);
        }
        if self.interface.kind == Kind::Bare {
            self.conf6.set(V6::AcceptDad, -1);
            self.conf6.set(V6::UseTempaddr, -1);
        }
    }

    fn members(&mut self, membership: Membership) -> &mut u32 {
        match membership {
            Membership::Promiscuous => &mut self.promiscuity,
            Membership::AllMulticast => &mut self.all_multicast,
            Membership::Multicast(mac) => {
                let at = self
                    .multicast
                    .iter()
                    .position(|entry| entry.0 == mac)
                    .unwrap_or_else(|| {
                        self.multicast.push((mac, 0));
                        self.multicast.len() - 1
                    });
                &mut self.multicast[at].1
            }
            Membership::Unicast => &mut self.unicast,
        }
    }

    /// The IPv6 MTU can be smaller than the device MTU.
    pub fn ip_mtu(&self, dst: IpAddr) -> usize {
        if dst.is_ipv6() {
            self.mtu.min(self.conf6.get(V6::Mtu) as usize)
        } else {
            self.mtu
        }
    }

    pub fn is_up(&self) -> bool {
        self.flags & flags::UP != 0
    }

    /// Whether packets come in by it, and go out for a socket.
    #[inline]
    pub fn is_open(&self) -> bool {
        self.flags & (flags::UP | flags::QUIET) == flags::UP
    }

    /// Whether what comes in by it comes from another machine.
    pub(super) fn is_of_card(&self) -> bool {
        matches!(self.interface.what(), What::Card) && self.interface.kind != Kind::Loopback
    }

    /// Whether this machine is one of the routers on the link. A link that
    /// has no multicast has no group of them.
    pub fn is_among_routers(&self) -> bool {
        self.conf6.get(V6::Forwarding) != 0 && self.flags & flags::MULTICAST != 0
    }

    /// Every flag, as `SIOCGIFFLAGS` reports them.
    pub fn all_flags(&self) -> u32 {
        let kind = match self.interface.kind {
            Kind::Loopback => flags::LOOPBACK,
            Kind::Ethernet => flags::BROADCAST,
            Kind::Bare => match self.interface.what() {
                What::Tunnel(tunnel) => tunnel.flags(),
                _ => flags::POINTOPOINT | flags::NOARP,
            },
        };
        let running = if self.is_up() && self.interface.carrier() {
            flags::RUNNING | flags::LOWER_UP
        } else {
            0
        };
        self.flags & !flags::QUIET | kind | running
    }

    /// Whether the link works, `IF_OPER_*`. Those that know nothing of one
    /// say so.
    pub fn operational_state(&self) -> u8 {
        const UNKNOWN: u8 = 0;
        const DOWN: u8 = 2;
        const UP: u8 = 6;
        match self.interface.what() {
            _ if self.interface.kind == Kind::Loopback => UNKNOWN,
            _ if !self.is_up() || !self.interface.carrier() => DOWN,
            What::Dummy | What::Tun(_) | What::Tunnel(_) | What::Wireguard(_) => UNKNOWN,
            _ => UP,
        }
    }

    pub fn index(&self) -> u32 {
        self.interface.index
    }
}

/// An address of an interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub ifindex: u32,
    pub addr: IpAddr,
    pub prefix_len: u8,
    /// The other end of a point-to-point link, which the prefix is then of.
    pub peer: Option<IpAddr>,
    /// The IPv4 broadcast address.
    pub broadcast: Option<Ipv4Addr>,
    /// The IPv4 label, the interface's name or an alias of it.
    pub label: Name,
    /// `ifa_scope`.
    pub scope: u8,
    /// `IFA_F_*`.
    pub flags: u32,
    /// One of [`address_protocol`].
    pub protocol: u8,
    /// `IFA_RT_PRIORITY`: the metric of the prefix route, zero for the usual.
    pub metric: u32,
    /// When the address ends, and when it is deprecated; `None` for an
    /// address that lasts.
    pub valid_until: Option<net::Instant>,
    pub preferred_until: Option<net::Instant>,
    temporary: Option<temporary::Temporary>,
    dad: Option<dad::Dad>,
    attempt: i32,
}

impl Address {
    /// An address an administrator set, lasting until removed.
    pub fn permanent(ifindex: u32, label: Name, addr: IpAddr, prefix_len: u8) -> Address {
        Address {
            ifindex,
            addr,
            prefix_len,
            peer: None,
            broadcast: None,
            label,
            scope: scope_of(addr),
            flags: address_flags::PERMANENT,
            protocol: 0,
            metric: 0,
            valid_until: None,
            preferred_until: None,
            temporary: None,
            dad: None,
            attempt: 0,
        }
    }

    /// RFC 4291 section 2.6.1, with the point-to-point exception of RFC 6164.
    pub fn anycast(&self, link: &Link) -> Option<Ipv6Addr> {
        let IpAddr::V6(addr) = self.addr else {
            return None;
        };
        if self.flags & address_flags::TENTATIVE != 0
            || !(1..127).contains(&self.prefix_len)
            || !link.is_up()
            || link.conf6.get(V6::Forwarding) == 0
        {
            return None;
        }
        let prefix = Ipv6Addr::from(u128::from(addr) & (u128::MAX << (128 - self.prefix_len)));
        (!prefix.is_unspecified()).then_some(prefix)
    }

    /// The IPv4 netmask.
    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(
            u32::MAX
                .checked_shl(32 - u32::from(self.prefix_len))
                .unwrap_or(0),
        )
    }

    pub fn prefix(&self) -> Prefix {
        let addr = self.peer.unwrap_or(self.addr);
        Prefix::masked(addr, self.prefix_len).expect("a valid prefix length")
    }

    /// What tells this address from the others of its interface, which has
    /// an IPv4 address once in each of its subnets, and an IPv6 one once.
    fn identity(&self) -> (IpAddr, Option<(IpAddr, u8)>) {
        let subnet = || {
            let prefix = self.prefix();
            (prefix.addr(), prefix.len())
        };
        (self.addr, self.addr.is_ipv4().then(subnet))
    }

    /// Whether `other` is this address.
    fn same(&self, other: &Address) -> bool {
        self.ifindex == other.ifindex
            && self.addr == other.addr
            && self.identity() == other.identity()
    }

    fn is_secondary(&self) -> bool {
        self.addr.is_ipv4() && self.flags & address_flags::SECONDARY != 0
    }
}

/// The directed broadcast address of an IPv4 prefix: `None` for one of two
/// addresses or of one, which have none.
pub fn broadcast_of(prefix: Prefix) -> Option<Ipv4Addr> {
    let IpAddr::V4(addr) = prefix.addr() else {
        return None;
    };
    (prefix.len() < 31).then(|| {
        let host = u32::MAX >> prefix.len();
        Ipv4Addr::from(u32::from(addr) | host)
    })
}

/// The scope Linux gives an address: host for loopback, link for IPv6
/// link-local, site for IPv6 site-local, else global.
pub fn scope_of(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(v4) if v4.is_loopback() => scope::HOST,
        IpAddr::V4(_) => scope::UNIVERSE,
        IpAddr::V6(v6) if v6.is_loopback() => scope::HOST,
        IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80 => scope::LINK,
        IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfec0 => scope::SITE,
        IpAddr::V6(_) => scope::UNIVERSE,
    }
}

/// One change to the configuration, as netlink announces it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// A link changed, or it appeared.
    Link(u32),
    /// A link appeared.
    Appeared(u32),
    /// A link had this name until now.
    Renamed(u32, Name),
    /// A link went down before it went, as it was then.
    Closed(Link),
    /// A link went, as it was at last.
    DelLink(Link),
    NewAddress(Address),
    DelAddress(Address),
    NewRoute(Route),
    DelRoute(Route),
    /// A routing rule, of IPv6 or not.
    NewRule(bool, Rule),
    DelRule(bool, Rule),
    NewNexthop(Nexthop),
    DelNexthop(Nexthop),
}

impl From<News> for Change {
    fn from(news: News) -> Change {
        match news {
            News::Gone(route) => Change::DelRoute(route),
            News::Changed(route) => Change::NewRoute(route),
        }
    }
}

/// The netlink request that made a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin {
    /// The port it came from, and its sequence number.
    pub port: u32,
    pub seq: u32,
    /// `NLM_F_ECHO`: the sender hears of the change too.
    pub echo: bool,
}

/// The changes that made `config`, and every change of a link's carrier,
/// pass here once readers can see them, for netlink sockets to tell their
/// groups, and for packet sockets to leave a link that went down and come
/// back when it is up. A program that finds the error of a packet socket can
/// read already that the link is down, one that reads that a link is gone
/// finds the error, and the device's event comes last, as on Linux. It runs
/// under the lock writers take, which keeps announcements in the order of
/// the changes, and may run in interrupt context: it must not block nor
/// change the configuration.
fn announce(net: &Net, config: &Config, changes: &LinkedList<Change>, origin: Option<Origin>) {
    use super::netlink::{announce, uevent::link_changed};
    let is_gone = |change: &&Change| matches!(change, Change::DelLink(_));
    let changed = changes.iter().filter(|change| !is_gone(change));
    let gone = changes.iter().filter(is_gone);
    changed.clone().for_each(|it| link_changed(config, it));
    announce(net, config, changed, origin);
    super::packet::links_changed(net, config, changes);
    if gone.clone().next().is_some() {
        announce(net, config, gone.clone(), origin);
        gone.for_each(|it| link_changed(config, it));
    }
}

/// What a change leaves to tell, in its order.
enum Step {
    Tell(Box<Change>),
    /// The routes that go with the next [`Sweep`] of the tables.
    Sweep,
}

impl Step {
    /// Whether it tells that link `index` changed.
    fn is_of_link(&self, index: u32) -> bool {
        matches!(self, Step::Tell(change) if **change == Change::Link(index))
    }
}

/// How many routes one step looks at and takes, while the lock that writers
/// take is held with interrupts off.
const LOOKS: usize = 4096;
const TAKES: usize = 256;

/// How many addresses of an interface go in one change.
const ADDRESSES: usize = 1024;

/// The changes that are not told yet, with the request that made them: those
/// from the first sweep on that is not over, and all that came after.
type Rest = VecDeque<(LinkedList<Step>, Option<Origin>)>;

/// Goes on with the sweeps of `routes` as far as one step does, and returns the
/// changes of `rest` that can be told by then.
fn go_on(routes: &mut route::Tables, rest: &mut Rest) -> Vec<(LinkedList<Change>, Option<Origin>)> {
    let mut budget = Budget {
        looks: LOOKS,
        changes: TAKES,
    };
    let mut told = Vec::new();
    let mut is_over = true;
    while let Some((steps, origin)) = rest.front_mut().filter(|_| is_over) {
        let mut changes = LinkedList::new();
        while let Some(step) = steps.pop_front() {
            match step {
                Step::Tell(change) => changes.push_back(*change),
                Step::Sweep => {
                    let tell = |news| changes.push_back(Change::from(news));
                    is_over = routes.go_on(&mut budget, tell);
                    if !is_over {
                        steps.push_front(Step::Sweep);
                        break;
                    }
                }
            }
        }
        told.push((changes, *origin));
        if is_over {
            rest.pop_front();
        }
    }
    told
}

/// The configuration of every interface.
#[derive(Clone, Default)]
pub struct Config {
    /// Counts the published snapshots.
    pub generation: u64,
    /// How often a link came or went, and an address.
    pub link_changes: u64,
    pub address_changes: u64,
    /// By index.
    pub links: Pieces<Link>,
    /// The index last given to a link.
    last_index: u32,
    /// By interface, its IPv4 addresses first, as Linux lists them: the
    /// primary address of each subnet, then the secondary ones, in the
    /// order added.
    pub addresses: Pieces<Address>,
    pub routes: route::Tables,
    /// The nexthop objects that routes may name.
    pub nexthops: Nexthops,
    /// Routes a router advertised, and when they end, by table and destination.
    pub timed_routes: Pieces<(Route, Option<net::Instant>)>,
    /// The neighbors this machine answers for, by interface.
    pub proxies: Pieces<(u32, IpAddr)>,
    /// The settings of all interfaces and of new ones.
    pub conf4: Shared<Values4>,
    pub conf6: Shared<Values6>,
    default_secret: Option<Secret>,
    /// All configurations share it that were published since the network was
    /// [quiet](super::quiet) the last time.
    era: Arc<()>,
}

/// Where packets to a destination go, as the route says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path {
    pub kind: RouteKind,
    /// The interface they leave by: `lo` for this machine.
    pub oif: u32,
    pub gateway: Option<IpAddr>,
    /// The source address the route prefers.
    pub prefsrc: Option<IpAddr>,
    /// The route's MTU, or its link's.
    pub mtu: usize,
    /// The largest segment to tell a TCP peer of, zero for what the MTU
    /// allows.
    pub advmss: usize,
}

impl Path {
    /// The destination is this machine: the packets never leave it.
    pub fn is_local(&self) -> bool {
        self.kind == RouteKind::Local
    }
}

impl Config {
    /// One like it to change. Never inlined, as it is on the stack before it is
    /// on the heap.
    #[inline(never)]
    fn copied(&self) -> Box<Config> {
        Box::new(self.clone())
    }

    fn room_for_address(&self, link: &Link) -> bool {
        let max = link.conf6.get(V6::MaxAddresses);
        max == 0
            || self
                .addresses_of(link.index())
                .filter(|a| a.addr.is_ipv6())
                .count()
                < max as usize
    }

    pub fn stable_secret(&self, whose: Whose) -> Option<Ipv6Addr> {
        match whose {
            Whose::All => None,
            Whose::Default => self.default_secret,
            Whose::Interface(index) => self.link(index)?.secret,
        }
        .map(|s| s.0)
    }

    pub fn link(&self, index: u32) -> Option<&Link> {
        let link = self.links.seek(|link| link.index() < index)?;
        (link.index() == index).then_some(link)
    }

    fn place_of(&self, index: u32) -> Option<usize> {
        let at = self.links.partition_point(|link| link.index() < index);
        let link = self.links.get(at)?;
        (link.index() == index).then_some(at)
    }

    pub fn link_named(&self, name: &[u8]) -> Option<&Link> {
        self.links
            .iter()
            .find(|link| link.interface.name.as_bytes() == name)
    }

    /// `wanted` as the name of one more link, with the first free number in
    /// the place of a `%d`: `EINVAL` if it is no name, `EEXIST` if it is
    /// taken.
    pub fn free_name(&self, wanted: &[u8]) -> Result<Name, Errno> {
        self.free_name_besides(wanted, &[])
    }

    /// The same, where a number that makes one of the names `not` is not free.
    pub fn free_name_besides(&self, wanted: &[u8], not: &[(u32, Name)]) -> Result<Name, Errno> {
        if is_odd(wanted) {
            return Err(Errno::EINVAL);
        }
        let Some(at) = wanted.iter().position(|&byte| byte == b'%') else {
            let name = Name::new(wanted).ok_or(Errno::EINVAL)?;
            return match self.link_named(wanted) {
                Some(_) => Err(Errno::EEXIST),
                None => Ok(name),
            };
        };
        let (front, back) = (&wanted[..at], &wanted[at + 1..]);
        let back = back.strip_prefix(b"d").ok_or(Errno::EINVAL)?;
        if back.contains(&b'%') {
            return Err(Errno::EINVAL);
        }
        // There may be very many links, so this looks at each name once.
        let names = self.links.iter().map(|link| &link.interface.name);
        let names = names.chain(not.iter().map(|(_, name)| name));
        let mut taken = alloc::vec![false; self.links.len() + not.len() + 1];
        for number in names.filter_map(|name| number_in(name.as_bytes(), front, back)) {
            if let Some(taken) = taken.get_mut(number) {
                *taken = true;
            }
        }
        let free = taken.iter().position(|taken| !taken);
        let number = alloc::format!("{}", free.expect("fewer names than numbers"));
        Name::new(&[front, number.as_bytes(), back].concat()).ok_or(Errno::EINVAL)
    }

    pub fn addresses_of(&self, index: u32) -> impl DoubleEndedIterator<Item = &Address> {
        self.addresses.equal(|address| address.ifindex.cmp(&index))
    }

    /// The address `addr` of interface `index`.
    pub fn address(&self, index: u32, addr: IpAddr) -> Option<&Address> {
        self.addresses_of(index)
            .find(|address| address.addr == addr)
    }

    /// The primary address of the subnet `address` is in: itself unless it
    /// is a secondary IPv4 address.
    fn primary_of(&self, address: &Address) -> Address {
        self.addresses_of(address.ifindex)
            .find(|a| {
                a.addr.is_ipv4()
                    && a.flags & address_flags::SECONDARY == 0
                    && a.prefix() == address.prefix()
            })
            .copied()
            .unwrap_or(*address)
    }

    /// Whether `addr` is this machine's: the local table says so.
    pub fn is_local(&self, addr: IpAddr) -> bool {
        self.routes.local(addr, None) == Some(RouteKind::Local)
    }

    /// The interface that has the address `addr`: `device`, if several do.
    pub fn link_with(&self, addr: IpAddr, device: u32) -> Option<u32> {
        let mut held = self.addresses.iter().filter(|held| held.addr == addr);
        let first = held.clone().next()?.ifindex;
        let named = held.any(|held| held.ifindex == device);
        Some(if named { device } else { first })
    }

    /// Whether the default route that `router` on interface `index` advertised
    /// is there.
    pub fn is_default_router(&self, index: u32, router: Ipv6Addr) -> bool {
        let router = IpAddr::V6(router);
        let mut routes = self.timed_routes.iter();
        routes.any(|(route, _)| is_default_by(route, index, router))
    }

    /// The route `flow` takes. Of several hops, one whose link is up. A machine
    /// that is no IPv6 router itself goes by one that gave no answer only if
    /// there is no other, as Linux does.
    pub fn find(&self, flow: &Flow) -> Result<Found<'_>, NoRoute> {
        let is_host = self.conf6.all.get(V6::Forwarding) == 0;
        let is_dead = |hop: &Hop| {
            let router = hop.gateway.filter(|by| by.is_ipv6() && flow.dst.is_ipv6());
            router.filter(|_| is_host).is_some_and(|router| {
                let link = self.link(hop.oif);
                link.is_some_and(|link| neighbor::has_failed(&link.interface, router))
            })
        };
        let is_open = |oif| self.link(oif).is_some_and(Link::is_open);
        self.routes.lookup_past(flow, is_open, is_dead)
    }

    /// Where the packets of `flow` go. The limited broadcast address goes
    /// out as broadcast through the route that covers it, as on Linux.
    #[inline]
    pub fn path(&self, flow: &Flow) -> Result<Path, NoRoute> {
        let own = flow.iif == LOOPBACK && flow.dst.is_ipv4();
        if own && ip_is_group(flow.dst) {
            if let Some(oif) = self.link_of_group(flow)? {
                return self.on_link(flow.dst, oif);
            }
        }
        let Found {
            route, hop, source, ..
        } = match self.find(flow) {
            Ok(found) => found,
            // Who names the interface needs no route to send over IPv4.
            Err(_) if own && flow.oif != 0 => return self.on_link(flow.dst, flow.oif),
            // A scoped IPv6 group names its link even on an upper
            // interface without a separate ff00::/8 route.
            Err(NoRoute::Network)
                if flow.iif == LOOPBACK && flow.oif != 0 && flow.dst.is_multicast() =>
            {
                return self.on_link(flow.dst, flow.oif)
            }
            Err(error) => return Err(error),
        };
        let (kind, gateway) = if flow.dst == IpAddr::V4(Ipv4Addr::BROADCAST) {
            (RouteKind::Broadcast, None)
        } else {
            (route.kind, hop.gateway)
        };
        let oif = match kind {
            RouteKind::Local | RouteKind::Anycast => LOOPBACK,
            RouteKind::Unicast | RouteKind::Broadcast | RouteKind::Multicast => hop.oif,
            _ => return Err(NoRoute::Network),
        };
        let link = self.link(oif).filter(|link| link.is_open());
        let link = link.ok_or(NoRoute::Network)?;
        let metrics = route.metrics();
        let limit = link.ip_mtu(flow.dst);
        Ok(Path {
            kind,
            oif,
            gateway,
            prefsrc: source,
            mtu: match metrics[rtax::MTU] {
                0 => limit,
                mtu => limit.min(mtu as usize),
            },
            advmss: metrics[rtax::ADVMSS] as usize,
        })
    }

    /// The interface that takes what this machine sends to the IPv4 group or
    /// the limited broadcast address of `flow`, if no route has a say in it:
    /// the one with the source address, or the one `flow` names when the
    /// group is of one link.
    fn link_of_group(&self, flow: &Flow) -> Result<Option<u32>, NoRoute> {
        if let (0, Some(src)) = (flow.oif, flow.src) {
            let address = self.addresses.iter().find(|address| address.addr == src);
            return match address {
                Some(address) => Ok(Some(address.ifindex)),
                None if self.is_local(src) => Ok(Some(LOOPBACK)),
                None => Err(NoRoute::Network),
            };
        }
        let IpAddr::V4(dst) = flow.dst else {
            return Ok(None);
        };
        let of_link = dst.is_broadcast() || dst.octets()[..3] == [224, 0, 0];
        Ok((of_link && flow.oif != 0).then_some(flow.oif))
    }

    /// The path to `dst` straight out of interface `oif`.
    fn on_link(&self, dst: IpAddr, oif: u32) -> Result<Path, NoRoute> {
        let link = self.link(oif).filter(|link| link.is_open());
        let link = link.ok_or(NoRoute::Network)?;
        Ok(Path {
            kind: match dst {
                _ if dst.is_multicast() => RouteKind::Multicast,
                IpAddr::V4(Ipv4Addr::BROADCAST) => RouteKind::Broadcast,
                _ => RouteKind::Unicast,
            },
            oif,
            gateway: None,
            prefsrc: None,
            mtu: link.ip_mtu(dst),
            advmss: 0,
        })
    }

    /// The source address for packets to `dst` along `path`: the route's
    /// preferred source, else an address of its interface, of the scope
    /// `dst` needs.
    pub fn source_along(&self, path: &Path, dst: IpAddr) -> Option<IpAddr> {
        self.source_with(path, dst, Preferences::default())
    }

    pub fn source_with(&self, path: &Path, dst: IpAddr, prefs: Preferences) -> Option<IpAddr> {
        if let Some(source) = path.prefsrc {
            return Some(source);
        }
        if let (true, IpAddr::V6(v6)) = (path.is_local(), dst) {
            if !v6.is_multicast() {
                return Some(dst);
            }
        }
        match dst {
            IpAddr::V6(dst) => self.select_v6(path.oif, dst, prefs),
            _ => self.select_source(path.oif, dst),
        }
    }

    /// An address to send to `dst` from by interface `index`, of the same
    /// family: one of the scope `dst` needs before others, and one in the
    /// subnet of `dst` before others, else the first. An interface without one
    /// of IPv4 borrows that of another, the loopback interface before others.
    pub fn select_source(&self, index: u32, dst: IpAddr) -> Option<IpAddr> {
        if let IpAddr::V6(dst) = dst {
            return self.select_v6(index, dst, Preferences::default());
        }
        let own = self.own_source(index, dst);
        own.or_else(|| {
            self.addresses
                .iter()
                .filter(|a| a.addr.is_ipv4() && !ip_is_loopback(a.addr))
                .filter(|a| a.scope < scope::LINK && a.flags & address_flags::SECONDARY == 0)
                .min_by_key(|a| a.ifindex)
                .map(|a| a.addr)
        })
    }

    /// The address of IPv4 that interface `index` itself has to send to `dst`
    /// from.
    pub fn own_source(&self, index: u32, dst: IpAddr) -> Option<IpAddr> {
        self.addresses_of(index)
            .filter(|a| a.addr.is_ipv4())
            .filter(|a| !ip_is_loopback(a.addr) || ip_is_loopback(dst) || index == LOOPBACK)
            .rev()
            .max_by_key(|a| a.prefix().contains(dst))
            .map(|a| a.addr)
    }

    fn select_v6(&self, index: u32, dst: Ipv6Addr, prefs: Preferences) -> Option<IpAddr> {
        use address_flags::*;
        self.addresses
            .iter()
            .filter_map(|a| {
                let IpAddr::V6(addr) = a.addr else {
                    return None;
                };
                let link = self.link(a.ifindex)?;
                if !link.is_up() || addr.is_loopback() && !dst.is_loopback() {
                    return None;
                }
                let optimistic = a.flags & OPTIMISTIC != 0;
                if a.flags & TENTATIVE != 0 && !optimistic {
                    return None;
                }
                let candidate = Candidate {
                    addr,
                    prefix_len: a.prefix_len,
                    outgoing: index == a.ifindex,
                    deprecated: a.flags & DEPRECATED != 0
                        || optimistic && !self.use_optimistic(link),
                    home: a.flags & HOMEADDRESS != 0,
                    temporary: a.flags & TEMPORARY != 0,
                    prefer_temporary: link.conf6.get(V6::UseTempaddr) >= 2,
                    optimistic,
                };
                Some((candidate.rank(dst, prefs)?, a.addr))
            })
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, addr)| addr)
    }

    /// When `route` ends, if it does.
    pub fn end_of(&self, route: &Route) -> Option<net::Instant> {
        let place = |route: &Route| (route.table, route.dst);
        let at = self
            .timed_routes
            .partition_point(|(timed, _)| place(timed) < place(route));
        let mut timed = self.timed_routes.from(at);
        let timed = timed
            .by_ref()
            .take_while(|(timed, _)| place(timed) == place(route));
        timed
            .filter(|(timed, _)| timed == route)
            .find_map(|(_, end)| *end)
    }

    /// The next DAD probe, temporary successor, deprecation or expiry.
    fn next_deadline(&self) -> Option<net::Instant> {
        let addresses = self.addresses.iter().flat_map(|address| {
            let preferred = address
                .preferred_until
                .filter(|_| address.flags & address_flags::DEPRECATED == 0);
            address
                .valid_until
                .into_iter()
                .chain(preferred)
                .chain(address.dad.and_then(|d| d.at))
                .chain(
                    address
                        .temporary
                        .and_then(|t| t.regenerate)
                        .filter(|_| address.dad.is_none()),
                )
        });
        let routes = self.timed_routes.iter().filter_map(|&(_, at)| at);
        addresses.chain(routes).min()
    }
}

/// Whether `addr` is an IPv4 group or the limited broadcast address.
fn ip_is_group(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V4(v4) if v4.is_multicast() || v4.is_broadcast())
}

fn ip_is_loopback(addr: IpAddr) -> bool {
    net::ip::is_loopback(addr)
}

/// Something the packet path does once a change is published.
enum Effect {
    /// Announce an IPv4 address with a gratuitous ARP.
    Announce(Arc<Interface>, Ipv4Addr),
    /// An Ethernet interface came up: ask for routers.
    SolicitRouters(Arc<Interface>),
    Probe(u32, Ipv6Addr, Option<Nonce>),
    /// An interface went down, or resolves its neighbors in another way:
    /// forget them.
    ForgetNeighbors(u32),
    /// An interface went down or away: no packet that waits for a program goes
    /// on by it.
    DropWaiting(u32),
    /// An interface came up or went down, or has another address or MTU:
    /// those joined with it follow.
    Follow(Arc<Interface>, Option<bool>),
    /// An interface is up or down again as under the last kernel.
    GoOn(Arc<Interface>, bool),
    /// Who asks for which frames changed: tell the card.
    ReceiveMode(Arc<Interface>),
}

/// The set of `items`, put in one by one: `collect` sorts them before, which
/// takes 4 KiB of the stack.
fn set_of<T: Ord>(items: impl Iterator<Item = T>) -> BTreeSet<T> {
    let mut set = BTreeSet::new();
    set.extend(items);
    set
}

/// The next configuration, as a change builds it.
pub struct Draft {
    config: Box<Config>,
    steps: LinkedList<Step>,
    /// The configuration differs in something no [`Change`] tells, such as
    /// when a route ends.
    dirty: bool,
    effects: LinkedList<Effect>,
    /// The WireGuard interfaces that come up or go down.
    tunnels: Vec<(Arc<Interface>, bool)>,
}

impl Draft {
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Lets go of all addresses, routes and rules at once, and tells nobody.
    #[cfg(feature = "ktest")]
    pub fn clear_paths(&mut self) {
        self.config.addresses = Pieces::default();
        self.config.routes = route::Tables::default();
        self.dirty = true;
    }

    fn tell(&mut self, change: Change) {
        self.steps.push_back(Step::Tell(Box::new(change)));
    }

    fn link_mut(&mut self, index: u32) -> Result<&mut Link, Errno> {
        let link = self.config.links.seek_mut(|link| link.index() < index);
        link.filter(|link| link.index() == index)
            .ok_or(Errno::ENODEV)
    }

    pub fn add_link(&mut self, mut link: Link) {
        link.take_settings(&self.config);
        let index = link.index();
        let is_before = |link: &Link| link.index() < index;
        self.config.links.insert_new(is_before, |_| false, link);
        self.resolve_rules();
        self.tell(Change::Appeared(index));
        self.tell(Change::Link(index));
    }

    /// The index of one more link: `wanted`, or `EBUSY` if it is taken, or
    /// the next free one after those given before, which none of `not` has.
    /// Those come in the order of their indices.
    pub fn take_index(&mut self, wanted: Option<u32>, not: &[(u32, Name)]) -> Result<u32, Errno> {
        let taken = |index: u32| self.config.link(index).is_some();
        if let Some(index) = wanted {
            return if taken(index) {
                Err(Errno::EBUSY)
            } else {
                Ok(index)
            };
        }
        const MOST: u32 = i32::MAX as u32;
        let last = self.config.last_index;
        let mut next = (last + 1..=MOST).chain(1..=last);
        let index = next.find(|&index| !taken(index) && !super::links::has_index(not, index));
        let index = index.ok_or(Errno::ENOSPC)?;
        self.config.last_index = index;
        Ok(index)
    }

    /// Takes link `index` away, with its addresses and routes, and returns
    /// it as it was before.
    pub fn remove_link(&mut self, index: u32) -> Result<Link, Errno> {
        let link = self.link_mut(index)?.clone();
        self.set_flags(index, 0)?;
        let addresses: Pieces<Address> = self.config.addresses_of(index).copied().collect();
        // An IPv4 route goes with any of its hops, an IPv6 one with the last.
        self.sweep_routes(true, move |route| {
            let several = !route.several().is_empty() && route.dst.addr().is_ipv4();
            several && route.passes(index)
        });
        self.withdraw(index, &addresses);
        self.sweep(Sweep::Hops {
            oif: index,
            v6: true,
        });
        self.sweep_routes(true, move |route| route.oif == index);
        let at = self.config.place_of(index);
        let last = self.config.links.remove(at.ok_or(Errno::ENODEV)?);
        self.config.proxies.retain(|&(on, _)| on != index);
        self.resolve_rules();
        if link.is_up() {
            let closed = self.steps.iter_mut().find(|step| step.is_of_link(index));
            let closed = closed.expect("a link that goes down changes");
            *closed = Step::Tell(Box::new(Change::Closed(last.clone())));
            self.effects.push_back(Effect::DropWaiting(index));
        }
        let steps = mem::take(&mut self.steps).into_iter();
        self.steps = steps.filter(|step| !step.is_of_link(index)).collect();
        self.tell(Change::DelLink(last));
        self.effects.push_back(Effect::ForgetNeighbors(index));
        Ok(link)
    }

    /// Makes link `index` another interface of the same port.
    fn replace(&mut self, index: u32, name: Name, mac: Mac) -> Result<(), Errno> {
        let link = self.link_mut(index)?;
        let old = &link.interface;
        let (net, port) = (old.net.clone(), old.port.clone());
        link.interface = Arc::new(Interface::new(net, index, name, mac, port));
        self.change_link(index);
        Ok(())
    }

    /// Calls link `index` `wanted`, and its addresses that had its name.
    pub fn rename(&mut self, index: u32, wanted: &[u8]) -> Result<(), Errno> {
        let old = self.link_mut(index)?.interface.clone();
        if old.name.as_bytes() == wanted {
            return Ok(());
        }
        let name = self.config.free_name(wanted)?;
        self.tell(Change::Renamed(index, old.name));
        self.replace(index, name, old.mac)?;
        let own = |a: &&mut Address| a.ifindex == index && a.label == old.name;
        for address in self.config.addresses.iter_mut().filter(own) {
            address.label = name;
        }
        self.resolve_rules();
        Ok(())
    }

    /// Finds the interfaces that rules name again.
    fn resolve_rules(&mut self) {
        let links = &self.config.links;
        for v6 in [false, true] {
            let rules = self.config.routes.rules_mut(v6);
            // There may be many of both.
            let names = rules.interfaces().map(|interface| (interface.name, 0));
            let mut named: BTreeMap<_, _> = names.collect();
            if named.is_empty() {
                continue;
            }
            for link in links.iter() {
                if let Some(index) = named.get_mut(&link.interface.name.padded()) {
                    *index = link.index();
                }
            }
            rules.resolve(|name| named.get(name).copied().unwrap_or(0));
        }
    }

    /// Adds a routing rule.
    pub fn add_rule(&mut self, v6: bool, rule: Rule) {
        self.config.routes.rules_mut(v6).add(rule.clone());
        self.tell(Change::NewRule(v6, rule));
    }

    /// An id for a nexthop whose request names none.
    pub fn take_nexthop_id(&mut self) -> u32 {
        self.config.nexthops.take_id()
    }

    /// Adds `nexthop`, or replaces the one with its id, which the routes
    /// that name it or a group it is in follow, unless one does not `agree`
    /// with the nexthops as they are by then.
    pub fn add_nexthop<E: From<nexthop::Error>>(
        &mut self,
        nexthop: Nexthop,
        create: bool,
        replace: bool,
        agree: impl Fn(&Config, &Route) -> Result<(), E>,
    ) -> Result<(), E> {
        let id = nexthop.id;
        let known = self.config.nexthops.get(id).is_some();
        self.config
            .nexthops
            .insert(nexthop.clone(), create, replace)?;
        self.tell(Change::NewNexthop(nexthop));
        if !known {
            return Ok(());
        }
        let nexthops = &self.config.nexthops;
        let mut ids: BTreeSet<u32> = nexthops.groups_of(id).into_iter().collect();
        ids.insert(id);
        let config = &self.config;
        (config.routes).each_by_nexthop(&ids, |route| agree(config, route))?;
        let leads = |id| (id, nexthops.leads(id).cloned());
        let leads = ids.into_iter().map(leads).collect();
        self.sweep_nexthops(leads, true);
        Ok(())
    }

    /// Removes nexthop `id`, with the routes that name it and the groups it
    /// was the last member of, for a request: `ENOENT` if there is none.
    pub fn delete_nexthop(&mut self, id: u32) -> Result<(), Errno> {
        let removed = self.remove_nexthops(&[id]);
        if removed.gone.is_empty() {
            return Err(Errno::ENOENT);
        }
        for nexthop in removed.gone {
            self.tell(Change::DelNexthop(nexthop));
        }
        for group in removed.changed {
            if let Some(group) = self.config.nexthops.get(group).cloned() {
                self.tell(Change::NewNexthop(group));
            }
        }
        Ok(())
    }

    fn remove_nexthops(&mut self, ids: &[u32]) -> nexthop::Removed {
        let nexthops = &mut self.config.nexthops;
        let removed = nexthops.remove(ids);
        if !removed.gone.is_empty() {
            let gone = removed.gone.iter().map(|nexthop| (nexthop.id, None));
            let changed = removed.changed.iter();
            let changed = changed.map(|&id| (id, nexthops.leads(id).cloned()));
            let leads = gone.chain(changed).collect();
            self.sweep_nexthops(leads, false);
        }
        removed
    }

    /// Has the routes that name one of the nexthops in `leads` lead where it
    /// does, or go if it did. Those that change `are_told` of.
    fn sweep_nexthops(&mut self, leads: BTreeMap<u32, Option<Leads>>, are_told: bool) {
        let loopback = super::LOOPBACK;
        let timed = &mut self.config.timed_routes;
        timed.edit(0, |(route, until)| match leads.get(&route.nexthop()) {
            None => Edit::Keep,
            Some(None) => Edit::Remove,
            Some(Some(leads)) => {
                let mut route = route.clone();
                route.follow(route.nexthop(), leads, loopback);
                Edit::Replace((route, *until))
            }
        });
        self.sweep(Sweep::Nexthops {
            leads: Arc::new(leads),
            loopback,
            is_told: are_told,
        });
    }

    /// Takes away the nexthops by interface `index`, which has gone down or
    /// lost its carrier. As on Linux, only their IPv6 routes are told of.
    fn flush_nexthops(&mut self, index: u32) {
        let by = |nexthop: &Nexthop| nexthop.oif() == Some(index);
        let gone: Vec<u32> = (self.config.nexthops.list(by).iter())
            .map(|nexthop| nexthop.id)
            .collect();
        self.remove_nexthops(&gone);
    }

    /// Removes the first routing rule `matches` picks.
    pub fn delete_rule(
        &mut self,
        v6: bool,
        matches: impl FnMut(&Rule) -> bool,
    ) -> Result<(), Errno> {
        let rule = self.config.routes.rules_mut(v6).remove(matches);
        self.tell(Change::DelRule(v6, rule.ok_or(Errno::ENOENT)?));
        Ok(())
    }

    /// Answers for neighbor `addr` on link `index`.
    pub fn add_proxy(&mut self, index: u32, addr: IpAddr) -> Result<(), Errno> {
        self.link_mut(index)?;
        if !self.config.proxies.contains(&(index, addr)) {
            self.config.proxies.push((index, addr));
            self.dirty = true;
        }
        Ok(())
    }

    pub fn remove_proxy(&mut self, index: u32, addr: IpAddr) -> Result<(), Errno> {
        let at = self.config.proxies.iter().position(|p| *p == (index, addr));
        self.config.proxies.remove(at.ok_or(Errno::ENOENT)?);
        self.dirty = true;
        Ok(())
    }

    /// Gives link `index` the address `mac` an administrator chose, which
    /// any Ethernet interface takes: `EOPNOTSUPP` for the others. The device
    /// of a card has to have it already: see [`super::links::set_mac`].
    pub fn set_mac(&mut self, index: u32, mac: Mac) -> Result<(), Errno> {
        let interface = self.link_mut(index)?.interface.clone();
        if interface.kind != Kind::Ethernet {
            return Err(Errno::EOPNOTSUPP);
        }
        if !mac.is_unicast() {
            return Err(Errno::EADDRNOTAVAIL);
        }
        match interface.what() {
            What::Vlan(vlan) => vlan.chose_mac(),
            What::Bridge(bridge) => bridge.chosen_mac.store(true, Ordering::Relaxed),
            _ => {}
        }
        self.take_mac(index, mac)
    }

    /// Gives link `index` the address `mac`. What it knew of its neighbors
    /// goes, and with `arp_notify` they hear of the new address.
    pub fn take_mac(&mut self, index: u32, mac: Mac) -> Result<(), Errno> {
        let old = self.link_mut(index)?.interface.clone();
        if old.mac == mac {
            return Ok(());
        }
        self.replace(index, old.name, mac)?;
        let link = self.link_mut(index)?.clone();
        let interface = link.interface.clone();
        self.effects.push_back(Effect::ForgetNeighbors(index));
        if link.is_up() && self.config.conf4.on(&link.conf4, V4::ArpNotify) {
            let own = self.config.addresses_of(index);
            let own = own.filter_map(|address| match address.addr {
                IpAddr::V4(addr) => Some(Effect::Announce(interface.clone(), addr)),
                IpAddr::V6(_) => None,
            });
            self.effects.extend(own);
        }
        self.effects.push_back(Effect::Follow(interface, None));
        Ok(())
    }

    /// [`Draft::take_mac`] for a bridge, whose address is that of a port: its
    /// link-local address goes with it.
    pub fn follow_mac(&mut self, index: u32, mac: Mac) -> Result<(), Errno> {
        if self.link_mut(index)?.interface.mac == mac {
            return Ok(());
        }
        self.take_mac(index, mac)?;
        let own = |a: &&Address| a.protocol == address_protocol::LINK_LOCAL;
        let held = self.config.addresses_of(index).find(own).copied();
        self.withdraw(index, &held.into_iter().collect());
        let link = self.link_mut(index)?.clone();
        if link.is_up() && !link.conf6.disabled() {
            self.add_link_local(&link);
            self.add_routes_of(&link);
        }
        Ok(())
    }

    /// Makes link `index` a port of the bridge `master`, or of none for zero.
    pub fn set_master(&mut self, index: u32, master: u32) -> Result<(), Errno> {
        let link = self.link_mut(index)?;
        if link.master != master {
            link.master = master;
            self.change_link(index);
        }
        Ok(())
    }

    pub fn set_group(&mut self, index: u32, group: u32) -> Result<(), Errno> {
        let link = self.link_mut(index)?;
        if link.group != group {
            link.group = group;
            self.change_link(index);
        }
        Ok(())
    }

    pub fn set_alias(&mut self, index: u32, alias: &[u8]) -> Result<(), Errno> {
        if alias.len() >= MOST_ALIAS {
            return Err(Errno::EINVAL);
        }
        let link = self.link_mut(index)?;
        if *link.alias != *alias {
            link.alias = alias.into();
            self.change_link(index);
        }
        Ok(())
    }

    pub fn set_queue_len(&mut self, index: u32, len: u32) -> Result<(), Errno> {
        let link = self.link_mut(index)?;
        if link.queue_len != len {
            link.queue_len = len;
            if let What::Tun(tun) = link.interface.what() {
                tun.set_room(len);
            }
            self.change_link(index);
        }
        Ok(())
    }

    /// Sets the flags an administrator sets on link `index`; bringing it
    /// up or down adds or flushes its routes. A VLAN comes up on an interface
    /// that is up, unless it is not bound to that: `ENETDOWN`. A WireGuard
    /// interface comes up if its sockets open.
    pub fn set_flags(&mut self, index: u32, wanted: u32) -> Result<(), Errno> {
        let link = self.link_mut(index)?;
        let before = link.flags;
        let after = wanted & flags::SETTABLE | before & flags::QUIET;
        if before == after {
            return Ok(());
        }
        if let (What::Vlan(vlan), true) = (link.interface.what(), after & !before & flags::UP != 0)
        {
            if !vlan.is_loose() && !vlan.lower.is_up() {
                return Err(Errno::ENETDOWN);
            }
        }
        for (flag, membership) in [
            (flags::PROMISC, Membership::Promiscuous),
            (flags::ALLMULTI, Membership::AllMulticast),
        ] {
            if (before ^ after) & flag != 0 {
                self.ask(index, membership, after & flag != 0)?;
            }
        }
        let link = self.link_mut(index)?;
        link.flags = after;
        let link = link.clone();
        self.change_link(index);
        if (before ^ after) & flags::NOARP != 0 {
            self.effects.push_back(Effect::ForgetNeighbors(index));
        }
        let up = after & flags::UP != 0;
        if (before & flags::UP != 0) != up {
            if up {
                link.interface.attach_queues(link.queue_len)?;
            }
            if matches!(link.interface.what(), What::Wireguard(_)) {
                if up {
                    self.prepare_tunnel(index)?;
                }
                self.tunnels.push((link.interface.clone(), up));
            }
            match up {
                true => self.bring_up(&link),
                false => self.bring_down(&link),
            }
            let follow = Effect::Follow(link.interface.clone(), Some(up));
            self.effects.push_back(follow);
        } else if up && after & !before & flags::NOARP != 0 {
            self.skip_dad(index);
        }
        Ok(())
    }

    /// Opens and closes the sockets of the WireGuard interfaces that come up
    /// and go down. This is the last that can fail of a change, and leaves
    /// them as they were if it does.
    fn turn_tunnels(&self) -> Result<(), Errno> {
        let turning = |wanted| {
            let tunnels = self.tunnels.iter().filter(move |(_, up)| *up == wanted);
            tunnels.filter_map(|(interface, _)| wireguard::of(&interface.port))
        };
        for (at, tunnel) in turning(true).enumerate() {
            if let Err(error) = tunnel.come_up() {
                turning(true).take(at).for_each(Wireguard::go_down);
                return Err(error);
            }
        }
        turning(false).for_each(Wireguard::go_down);
        Ok(())
    }

    /// Settings of a WireGuard interface that comes up. It has no address of
    /// its own making, and nobody is told of a shorter way: that one would not
    /// be sealed.
    fn prepare_tunnel(&mut self, index: u32) -> Result<(), Errno> {
        for whose in [Whose::Interface(index), Whose::All] {
            self.configure_v4(whose, V4::SendRedirects, 0)?;
        }
        self.link_mut(index)?.conf6.set(V6::AddrGenMode, 1);
        Ok(())
    }

    fn bring_up(&mut self, link: &Link) {
        let index = link.index();
        let interface = &link.interface;
        if interface.kind == Kind::Loopback {
            // Linux devinet's NETDEV_UP path supplies neither IFA_BROADCAST
            // nor IFA_PROTO. The subnet still brings a broadcast route.
            self.insert_address(Address::permanent(
                index,
                interface.name,
                Ipv4Addr::LOCALHOST.into(),
                8,
            ));
        }
        let mut addresses = mem::take(&mut self.config.addresses);
        addresses.edit(0, |address| {
            if address.ifindex != index || !address.addr.is_ipv6() {
                return Edit::Keep;
            }
            let mut address = *address;
            self.config.begin_dad(&mut address);
            if address.dad.is_none() {
                self.steps
                    .push_back(Step::Tell(Box::new(Change::NewAddress(address))));
            }
            Edit::Replace(address)
        });
        self.config.addresses = addresses;
        self.start_v6(link);
        self.add_routes_of(link);
    }

    /// Gives `link`, which is up, the IPv6 addresses every interface has,
    /// unless it has no IPv6 at all.
    fn start_v6(&mut self, link: &Link) {
        let index = link.index();
        let interface = &link.interface;
        if link.conf6.disabled() {
            return;
        }
        if interface.kind == Kind::Loopback {
            let localhost = IpAddr::V6(Ipv6Addr::LOCALHOST);
            let mut address = Address::permanent(index, interface.name, localhost, 128);
            address.protocol = address_protocol::LOOPBACK;
            self.insert_address(address);
            return;
        }
        match interface.what() {
            // Linux gives none to a tunnel for IPv4 only.
            What::Tunnel(tunnel) if tunnel.flavor == Flavor::Ipip => {}
            What::Tunnel(tunnel) if tunnel.has_addresses_of_ends(link) => {
                self.add_addresses_of_ends(link, tunnel);
            }
            _ => self.add_link_local(link),
        }
        let groups = IpAddr::V6(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0));
        let groups = Prefix::new(groups, 8).expect("a prefix");
        self.add_kernel_route(Route {
            oif: index,
            metric: V6_PREFIX_METRIC,
            ..Route::new(table::LOCAL, groups, RouteKind::Multicast)
        });
        interface.solicitations.store(0, Ordering::Relaxed);
        interface.advertised.store(false, Ordering::Relaxed);
        self.effects
            .push_back(Effect::SolicitRouters(interface.clone()));
    }

    pub fn set_secret(&mut self, whose: Whose, secret: Ipv6Addr) -> Result<(), Errno> {
        match whose {
            Whose::All => return Err(Errno::EIO),
            Whose::Default => {
                self.config.default_secret = Some(Secret(secret));
                for link in self.config.links.iter_mut() {
                    link.conf6.set(V6::AddrGenMode, 2);
                }
            }
            Whose::Interface(index) => {
                let link = self.link_mut(index)?;
                link.secret = Some(Secret(secret));
                link.conf6.set(V6::AddrGenMode, 2);
            }
        }
        self.dirty = true;
        Ok(())
    }

    fn stable_address(&self, link: &Link, prefix: Ipv6Addr, count: u8) -> Option<Ipv6Addr> {
        let secret = link.secret.or(self.config.default_secret)?;
        let mac = link.interface.permanent_mac().unwrap_or(Mac::ZERO);
        slaac::stable(prefix, secret.0, mac, count)
    }

    /// Gives the interface of `tunnel` the IPv6 addresses made of the IPv4 one
    /// of this end, or of those of this machine if it has none: a link-local
    /// one if it leads to one other end, or else the compatible one.
    fn add_addresses_of_ends(&mut self, link: &Link, tunnel: &Tunnel) {
        let ends = tunnel.settings().ends;
        let single = !ends.remote.is_unspecified();
        if single && link.conf6.get(V6::AddrGenMode) == 1 {
            return;
        }
        let here = |address: &&Address| {
            let everywhere = address.scope < scope::LINK;
            let own = !single && address.scope == scope::HOST;
            let up = || self.config.link(address.ifindex).is_some_and(Link::is_up);
            address.addr.is_ipv4() && (everywhere || own) && up()
        };
        let found: Vec<IpAddr> = match ends.local.is_unspecified() {
            true => {
                let here = self.config.addresses.iter().filter(here);
                here.map(|address| address.addr).collect()
            }
            false => alloc::vec![ends.local],
        };
        let (high, prefix_len) = match single {
            true => (0xfe80 << 112, 64),
            false => (0, 96),
        };
        let formed = found.into_iter().filter_map(|address| match address {
            IpAddr::V4(v4) => Some(Ipv6Addr::from_bits(high | u128::from(v4.to_bits()))),
            IpAddr::V6(_) => None,
        });
        self.insert_formed(link, formed, prefix_len);
    }

    /// Gives `link`, which has no MAC addresses, those of the addresses
    /// `formed` that it has not. There may be many thousands: they go in at
    /// once.
    fn insert_formed(
        &mut self,
        link: &Link,
        formed: impl Iterator<Item = Ipv6Addr>,
        prefix_len: u8,
    ) {
        let index = link.index();
        let mut held = set_of(self.config.addresses_of(index).map(|a| a.addr));
        let new: Pieces<Address> = formed
            .map(IpAddr::V6)
            .filter(|&addr| held.insert(addr))
            .map(|addr| Address::permanent(index, link.interface.name, addr, prefix_len))
            .collect();
        let after = |a: &Address| (a.ifindex, a.addr.is_ipv6()) <= (index, true);
        for &address in new.iter() {
            self.tell(Change::NewAddress(address));
        }
        let (before, behind) = self.config.addresses.split(after);
        self.config.addresses = before.chain(new.iter()).chain(behind).copied().collect();
    }

    /// A TUN has no EUI. Pick a secret once and keep it across down/up.
    fn add_link_local(&mut self, link: &Link) {
        let interface = &link.interface;
        let index = link.index();
        let Ok(current) = self.link_mut(index) else {
            return;
        };
        let id = match interface.what() {
            What::Tunnel(tunnel) if interface.kind == Kind::Bare => tunnel.interface_id(),
            _ => Some(interface.mac)
                .filter(|mac| !mac.is_zero())
                .map(slaac::interface_id),
        };
        if id.is_none() && interface.kind == Kind::Bare && current.conf6.get(V6::AddrGenMode) == 0 {
            current.conf6.set(V6::AddrGenMode, 3);
        }
        let mode = current.conf6.get(V6::AddrGenMode);
        if mode == 3 && current.secret.is_none() {
            let mut bytes = [0; 16];
            crate::random::fill(&mut bytes);
            current.secret = Some(Secret(bytes.into()));
        }
        let Some(link) = self.config.link(index) else {
            return;
        };
        let prefix = Ipv6Addr::from(0xfe80u128 << 112);
        let formed = match (mode, id) {
            (0, Some(id)) => slaac::address_of(prefix, id),
            (2 | 3, _) => {
                let Some(addr) = self.stable_address(link, prefix, 0) else {
                    return;
                };
                addr
            }
            _ => return,
        };
        let mut address = Address::permanent(index, interface.name, formed.into(), 64);
        address.protocol = address_protocol::LINK_LOCAL;
        if self.config.optimistic(link) && self.config.conf6.all.get(V6::Forwarding) == 0 {
            address.flags |= address_flags::OPTIMISTIC;
        }
        if mode >= 2 {
            address.flags |= address_flags::STABLE_PRIVACY;
        }
        self.insert_address(address);
    }

    /// Only permanent, non-local addresses can survive administrative down. The
    /// caller [forgets](Self::forget_sources) what this adds to `removed`.
    fn drop_v6_addresses(
        &mut self,
        index: u32,
        retain_permanent: bool,
        removed: &mut Pieces<Address>,
    ) {
        let addresses = &mut self.config.addresses;
        let first = addresses.partition_point(|address| address.ifindex < index);
        addresses.edit(first, |address| {
            if address.ifindex != index {
                return Edit::Stop;
            }
            if address.addr.is_ipv4() {
                return Edit::Keep;
            }
            let survives = retain_permanent
                && address.flags & address_flags::PERMANENT != 0
                && !matches!(address.scope, scope::LINK | scope::HOST);
            if !survives {
                self.steps
                    .push_back(Step::Tell(Box::new(Change::DelAddress(*address))));
                removed.push(*address);
                return Edit::Remove;
            }
            let mut address = Address {
                dad: None,
                ..*address
            };
            if address.flags & address_flags::NODAD == 0 {
                address.flags |= address_flags::TENTATIVE;
            }
            Edit::Replace(address)
        });
    }

    /// Writes a setting of `net.ipv4.conf`.
    pub fn configure_v4(&mut self, whose: Whose, setting: V4, value: i32) -> Result<(), Errno> {
        if let Whose::Interface(index) = whose {
            self.link_mut(index)?;
        }
        let links = self.config.links.iter_mut();
        let links = links.map(|link| (link.interface.index, &mut link.conf4));
        self.config.conf4.write(whose, setting, value, links);
        self.dirty = true;
        Ok(())
    }

    /// Writes a setting of `net.ipv6.conf`, but not [for each
    /// interface](Net::configure_v6). An interface loses its IPv6 addresses and
    /// routes with `disable_ipv6`, and gets those every interface has back
    /// without; a router forgets the routers it heard.
    pub fn configure_v6(&mut self, whose: Whose, setting: V6, value: i32) -> Result<(), Errno> {
        if setting == V6::HopLimit && !(1..=255).contains(&value) {
            return Err(Errno::EINVAL);
        }
        if setting == V6::Mtu {
            if value < 1280 {
                return Err(Errno::EINVAL);
            }
            if let Whose::Interface(index) = whose {
                if value as usize > self.link_mut(index)?.mtu {
                    return Err(Errno::EINVAL);
                }
            }
        }
        if setting == V6::AddrGenMode && !(0..=3).contains(&value) {
            return Err(Errno::EINVAL);
        }
        if setting == V6::AddrGenMode
            && value == 2
            && matches!(whose, Whose::Interface(_))
            && self.config.stable_secret(whose).is_none()
            && self.config.default_secret.is_none()
        {
            return Err(Errno::EINVAL);
        }
        if let Whose::Interface(index) = whose {
            let link = self.link_mut(index)?.clone();
            return self.configure_links_v6(&[link], setting, value);
        }
        self.config.conf6.write(whose, setting, value);
        self.dirty = true;
        Ok(())
    }

    /// Writes what all interfaces have of `setting` for the next few of them, from
    /// index `from` on. Returns where to go on, if there are more.
    fn configure_some_v6(&mut self, from: u32, setting: V6) -> Result<Option<u32>, Errno> {
        const AT_ONCE: usize = 64;
        let links = &self.config.links;
        let first = links.partition_point(|link| link.index() < from);
        let some: Vec<Link> = links.from(first).take(AT_ONCE).cloned().collect();
        self.configure_links_v6(&some, setting, self.config.conf6.all.get(setting))?;
        let last = some.get(AT_ONCE - 1);
        Ok(last.map(|link| link.index() + 1))
    }

    /// Writes a setting of the interfaces that are `before` it. The routes that go
    /// with those that lose IPv6, or hear no routers any more, go together.
    fn configure_links_v6(
        &mut self,
        before: &[Link],
        setting: V6,
        value: i32,
    ) -> Result<(), Errno> {
        self.dirty = true;
        let (mut disabled, mut deaf) = (BTreeSet::new(), BTreeSet::new());
        let mut removed = Pieces::new();
        for old in before {
            let index = old.index();
            let link = self.link_mut(index)?;
            link.conf6.write(setting, value);
            let link = link.clone();
            if old.conf6.get(V6::AddrGenMode) != link.conf6.get(V6::AddrGenMode)
                && link.is_up()
                && !link.conf6.disabled()
                && link.interface.kind != Kind::Loopback
            {
                self.add_link_local(&link);
                self.add_routes_of(&link);
            }
            match (old.conf6.disabled(), link.conf6.disabled()) {
                (false, true) => {
                    self.drop_v6_addresses(index, false, &mut removed);
                    disabled.insert(index);
                }
                (true, false) if link.is_up() => {
                    self.start_v6(&link);
                    self.add_routes_of(&link);
                }
                _ => {}
            }
            if (old.conf6.get(V6::Forwarding) != 0) != (link.conf6.get(V6::Forwarding) != 0) {
                let join = link.conf6.get(V6::Forwarding) != 0;
                let router = if join { &link } else { old };
                let routes: Pieces<_> = self
                    .config
                    .addresses_of(index)
                    .filter_map(|a| anycast_route(router, a))
                    .collect();
                for route in routes.iter() {
                    match join {
                        true => self.add_kernel_route(route.clone()),
                        false => self.drop_routes(route.table, route.dst, |held| held == route),
                    }
                }
                self.effects
                    .push_back(Effect::ReceiveMode(link.interface.clone()));
            }
            if old.conf6.hears_routers() && !link.conf6.hears_routers() {
                deaf.insert(index);
            }
        }
        self.forget_sources(&removed);
        if !disabled.is_empty() {
            self.sweep_routes(true, move |route| {
                let own = route.dst.addr().is_ipv6() && route.nexthop() == 0;
                own && route.hops().any(|hop| disabled.contains(&hop.oif))
            });
        }
        let any = Prefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).expect("a prefix");
        let mut first = (!deaf.is_empty()).then_some(0);
        while let Some(id) = first.and_then(|id| self.config.routes.ids(id).next()) {
            self.drop_routes(id, any, |route| {
                route.protocol == protocol::RA && deaf.contains(&route.oif)
            });
            first = id.checked_add(1);
        }
        Ok(())
    }

    fn add_routes_of(&mut self, link: &Link) {
        let addresses: Vec<Address> = self.config.addresses_of(link.index()).copied().collect();
        for address in addresses {
            self.add_address_routes(link, &address);
        }
    }

    /// `SIOCADDMULTI` and `SIOCDELMULTI`.
    pub fn global_multicast(&mut self, index: u32, mac: Mac, add: bool) -> Result<(), Errno> {
        let addresses = &mut self.link_mut(index)?.global_multicast;
        match (add, addresses.iter().position(|&a| a == mac)) {
            (true, None) => addresses.push(mac),
            (true, Some(_)) => return Ok(()),
            (false, None) => return Err(Errno::ENOENT),
            (false, Some(at)) => {
                addresses.swap_remove(at);
            }
        }
        self.ask(index, Membership::Multicast(mac), add)
    }

    /// Counts one more or one less asking link `index` for the frames of
    /// `membership`.
    pub fn ask(&mut self, index: u32, membership: Membership, more: bool) -> Result<(), Errno> {
        let link = self.link_mut(index)?;
        let count = link.members(membership);
        *count = if more {
            count.checked_add(1).ok_or(Errno::EOVERFLOW)?
        } else {
            count.saturating_sub(1)
        };
        link.multicast.retain(|entry| entry.1 != 0);
        let interface = link.interface.clone();
        self.effects.push_back(Effect::ReceiveMode(interface));
        // Linux announces no change of the addresses a card receives.
        match membership {
            Membership::Unicast | Membership::Multicast(_) => self.dirty = true,
            _ => self.change_link(index),
        }
        Ok(())
    }

    /// [`Draft::ask`] for the frames to `count` more unicast addresses.
    pub fn ask_for_addresses(&mut self, index: u32, count: u32) -> Result<(), Errno> {
        let link = self.link_mut(index)?;
        link.unicast = link.unicast.checked_add(count).ok_or(Errno::EOVERFLOW)?;
        let interface = link.interface.clone();
        self.effects.push_back(Effect::ReceiveMode(interface));
        self.dirty = true;
        Ok(())
    }

    /// Notes that link `index` changed, once however much of it did.
    fn change_link(&mut self, index: u32) {
        // The last one was most often of the same link.
        if !self.steps.iter().rev().any(|step| step.is_of_link(index)) {
            self.tell(Change::Link(index));
        }
    }

    /// Adds the routes `address` brings, and announces it to the link.
    fn add_address_routes(&mut self, link: &Link, address: &Address) {
        for route in address_routes(&self.config, link, address) {
            self.add_kernel_route(route);
        }
        if let (IpAddr::V4(v4), Kind::Ethernet, true) =
            (address.addr, link.interface.kind, link.is_up())
        {
            self.effects
                .push_back(Effect::Announce(link.interface.clone(), v4));
        }
    }

    /// Drops the routes to `dst` in table `id` that `gone` picks.
    fn drop_routes(&mut self, id: u32, dst: Prefix, gone: impl Fn(&Route) -> bool) {
        for route in self.config.routes.take(id, dst, &gone).iter() {
            self.tell(Change::DelRoute(route.clone()));
        }
        self.forget_ends(id, dst, gone);
    }

    /// Lets the routes to `dst` in table `id` that `gone` picks end no more.
    fn forget_ends(&mut self, id: u32, dst: Prefix, gone: impl Fn(&Route) -> bool) {
        let timed = &mut self.config.timed_routes;
        let at = timed.partition_point(|(route, _)| (route.table, route.dst) < (id, dst));
        timed.edit(at, |(route, _)| {
            if (route.table, route.dst) != (id, dst) {
                Edit::Stop
            } else if gone(route) {
                Edit::Remove
            } else {
                Edit::Keep
            }
        });
    }

    /// Notes when `route` ends, in the place of what is known of its like.
    fn note_end(&mut self, route: Route, seconds: u32, now: net::Instant) {
        let place = (route.table, route.dst);
        let timed = &mut self.config.timed_routes;
        let at = timed.partition_point(|(route, _)| (route.table, route.dst) <= place);
        timed.insert(at, (route, until(now, seconds)));
    }

    /// Begins `sweep`. Who reads the configuration finds the routes as it
    /// leaves them, and [`Net::publish`] and then others go through them.
    fn sweep(&mut self, sweep: Sweep) {
        self.config.routes.sweep(sweep);
        self.steps.push_back(Step::Sweep);
    }

    /// Drops every route `takes` picks, and says nothing of the IPv4 ones if
    /// that `is_quiet`.
    fn sweep_routes(
        &mut self,
        is_quiet: bool,
        takes: impl Fn(&Route) -> bool + Send + Sync + 'static,
    ) {
        self.config.timed_routes.retain(|(route, _)| !takes(route));
        let takes = Arc::new(takes);
        self.sweep(Sweep::Routes { takes, is_quiet });
    }

    /// Has what is about to change of the routes to `dst` in table `id` no
    /// longer depend on sweeps.
    fn settle(&mut self, id: u32, dst: Prefix) {
        let steps = &mut self.steps;
        let tell = |news| steps.push_back(Step::Tell(Box::new(Change::from(news))));
        self.config.routes.settle(id, dst, tell);
    }

    /// Takes away what there is when the last hold of a namespace goes.
    fn end(&mut self) {
        let mut routes = mem::take(&mut self.config.routes);
        for v6 in [false, true] {
            *routes.rules_mut(v6) = route::Rules::new(v6);
        }
        *self.config = Config {
            generation: self.config.generation,
            routes,
            era: self.config.era.clone(),
            ..Config::default()
        };
        self.sweep_routes(true, |_| true);
    }

    /// An interface that goes down keeps its IPv4 addresses and their local
    /// routes: they still name this machine.
    fn bring_down(&mut self, link: &Link) {
        let index = link.index();
        self.flush_nexthops(index);
        let up = self.up_besides(index);
        self.sweep_routes(true, move |route| {
            let own = route.kind == RouteKind::Local && route.dst.addr().is_ipv4();
            // The nexthops by the link are gone, and those left are by others.
            if route.nexthop() != 0 && !route.is_blackhole() {
                return false;
            }
            // A route with another way stays while that way is open.
            let others = route.several().iter().any(|hop| up.contains(&hop.oif));
            route.passes(index) && !own && !others
        });
        let keep = match self.config.conf6.all.get(V6::KeepAddrOnDown) {
            0 => link.conf6.get(V6::KeepAddrOnDown),
            all => all,
        };
        let mut removed = Pieces::new();
        self.drop_v6_addresses(index, keep > 0, &mut removed);
        self.forget_sources(&removed);
        self.effects.push_back(Effect::ForgetNeighbors(index));
        self.effects.push_back(Effect::DropWaiting(index));
    }

    /// Sets link `index`'s MTU as an administrator does, within what its
    /// device takes and what stands below it.
    pub fn set_mtu(&mut self, index: u32, mtu: usize) -> Result<(), Errno> {
        let interface = self.link_mut(index)?.interface.clone();
        if !(interface.min_mtu()..=interface.max_mtu).contains(&mtu) {
            return Err(Errno::EINVAL);
        }
        let room = |lower: &Port| lower.link().is_none_or(|link| mtu <= link.mtu);
        match interface.what() {
            What::Vlan(vlan) if !room(&vlan.lower) => return Err(Errno::ERANGE),
            What::Macvlan(macvlan) if !room(&macvlan.lower) => return Err(Errno::EINVAL),
            What::Bridge(bridge) => bridge.chosen_mtu.store(true, Ordering::Relaxed),
            _ => {}
        }
        self.take_mtu(index, mtu)
    }

    /// Gives link `index` the MTU `mtu`.
    pub fn take_mtu(&mut self, index: u32, mtu: usize) -> Result<(), Errno> {
        let link = self.link_mut(index)?;
        if link.mtu != mtu {
            link.mtu = mtu;
            link.conf6.set(V6::Mtu, mtu as i32);
            let interface = link.interface.clone();
            self.change_link(index);
            self.effects.push_back(Effect::Follow(interface, None));
        }
        Ok(())
    }

    /// Adds `address` and the routes it brings: `EEXIST` if the interface
    /// has it already, `EINVAL` if its subnet has another scope there.
    pub fn add_address(&mut self, address: Address) -> Result<(), Errno> {
        let link = self
            .config
            .link(address.ifindex)
            .ok_or(Errno::ENODEV)?
            .clone();
        if address.addr.is_ipv6() && link.conf6.disabled() {
            return Err(Errno::EACCES);
        }
        if self.config.addresses.iter().any(|a| a.same(&address)) {
            return Err(Errno::EEXIST);
        }
        if address.addr.is_ipv4() && self.config.primary_of(&address).scope != address.scope {
            return Err(Errno::EINVAL);
        }
        if address.addr.is_ipv4() {
            self.link_mut(address.ifindex)?.conf4.settle();
        } else if address.flags & (address_flags::NODAD | address_flags::OPTIMISTIC) == 0 {
            // inet6_addr_add reports a manual address before DAD starts,
            // even when interface policy lets it complete without a probe.
            self.tell(Change::NewAddress(Address {
                flags: address.flags | address_flags::TENTATIVE,
                ..address
            }));
        }
        self.assign_address(&link, address, inet::now());
        Ok(())
    }

    fn assign_address(&mut self, link: &Link, address: Address, now: net::Instant) {
        let address = self.insert_address(address);
        self.add_address_routes(link, &address);
        if address.flags & address_flags::MANAGETEMPADDR != 0 {
            self.manage_temporary(address, now);
        }
    }

    /// Puts `address`, unless the interface has it, in its place, as a
    /// secondary one when its subnet has an IPv4 address already.
    fn insert_address(&mut self, mut address: Address) -> Address {
        if self.config.addresses.iter().any(|a| a.same(&address)) {
            return address;
        }
        if address.addr.is_ipv4() {
            address.flags &= !address_flags::SECONDARY;
        }
        if address.addr.is_ipv4() && self.config.primary_of(&address) != address {
            address.flags |= address_flags::SECONDARY;
        }
        if address.addr.is_ipv6() {
            self.config.begin_dad(&mut address);
        }
        let key = |a: &Address| {
            let secondary = a.flags & address_flags::SECONDARY != 0;
            (a.ifindex, a.addr.is_ipv6(), secondary)
        };
        let at = self
            .config
            .addresses
            .partition_point(|a| key(a) <= key(&address));
        self.config.addresses.insert(at, address);
        let optimistic = address.flags & address_flags::OPTIMISTIC != 0;
        if address.flags & address_flags::TENTATIVE == 0
            || optimistic
                && address.dad.is_some()
                && self
                    .config
                    .link(address.ifindex)
                    .is_some_and(|link| self.config.use_optimistic(link))
        {
            self.tell(Change::NewAddress(address));
        } else {
            self.dirty = true;
        }
        address
    }

    /// Removes `address` and the routes only it brings. The secondary
    /// addresses of an IPv4 subnet go with its primary one, and with the
    /// last IPv4 address of an interface go all IPv4 routes that have no
    /// other way.
    pub fn remove_address(&mut self, address: &Address) -> Result<(), Errno> {
        let address = *self
            .config
            .addresses
            .iter()
            .find(|a| a.same(address))
            .ok_or(Errno::EADDRNOTAVAIL)?;
        self.remove_addresses([address]);
        Ok(())
    }

    /// Removes the addresses `ended`, those of one interface together, and
    /// what goes with each.
    fn remove_addresses(&mut self, ended: impl IntoIterator<Item = Address>) {
        let mut by_link: BTreeMap<u32, Pieces<Address>> = BTreeMap::new();
        for address in ended {
            by_link.entry(address.ifindex).or_default().push(address);
        }
        for (index, ended) in by_link {
            let primary = |a: &&Address| a.addr.is_ipv4() && !a.is_secondary();
            let subnets = ended.iter().filter(primary).map(|a| a.identity().1);
            let subnets = set_of(subnets);
            let public = |a: &&Address| a.flags & address_flags::MANAGETEMPADDR != 0;
            let publics = set_of(ended.iter().filter(public).map(|a| a.addr));
            let follows = |a: &&Address| {
                let public = a.temporary.map(|temporary| temporary.public.into());
                public.is_some_and(|public| publics.contains(&public))
                    || a.is_secondary() && subnets.contains(&a.identity().1)
            };
            let mut gone: Pieces<Address> = self
                .config
                .addresses_of(index)
                .filter(follows)
                .copied()
                .collect();
            let known = set_of(gone.iter().map(Address::identity));
            let others = ended.iter().filter(|a| !known.contains(&a.identity()));
            gone.extend(others.copied());
            self.withdraw(index, &gone);
        }
    }

    /// Takes the addresses `gone` from interface `index` with the routes that
    /// no other address of it brings. An interface may have many thousands,
    /// so this looks at each of them and at each route a few times only.
    fn withdraw(&mut self, index: u32, gone: &Pieces<Address>) {
        let Some(link) = self.config.link(index).cloned() else {
            return;
        };
        if gone.is_empty() {
            return;
        }
        let key = |route: &Route| (route.table, route.dst.addr(), route.dst.len(), route.metric);
        let brought = |config: &Config, address: &Address| address_routes(config, &link, address);
        let brings: Pieces<Vec<Route>> = gone.iter().map(|a| brought(&self.config, a)).collect();
        let mut routes: BTreeMap<_, Vec<Route>> = BTreeMap::new();
        for route in brings.iter().flatten() {
            let same = routes.entry(key(route)).or_default();
            if !same.contains(route) {
                same.push(route.clone());
            }
        }
        let identities = set_of(gone.iter().map(Address::identity));
        let addresses = &mut self.config.addresses;
        let first = addresses.partition_point(|a| a.ifindex < index);
        addresses.edit(first, |a| match a.ifindex == index {
            true if identities.contains(&a.identity()) => Edit::Remove,
            true => Edit::Keep,
            false => Edit::Stop,
        });
        for other in self.config.addresses_of(index) {
            for kept in brought(&self.config, other) {
                if let Some(same) = routes.get_mut(&key(&kept)) {
                    same.retain(|route| *route != kept);
                }
            }
        }
        let picked = |route: &Route| routes.get(&key(route)).is_some_and(|r| r.contains(route));
        self.config.timed_routes.retain(|(route, _)| !picked(route));
        let mut dropped: BTreeMap<_, Pieces<Route>> = BTreeMap::new();
        for (key, same) in &routes {
            if let Some(Route { table, dst, .. }) = same.first() {
                let gone = |route: &Route| same.contains(route);
                dropped.insert(*key, self.config.routes.take(*table, *dst, gone));
            }
        }
        // A route follows the last address that brings it, as Linux announces
        // them.
        let mut steps = LinkedList::new();
        let mut tell = |change| steps.push_front(Step::Tell(Box::new(change)));
        for (address, brings) in gone.iter().rev().zip(brings.iter().rev()) {
            for route in brings.iter().rev() {
                let Some(same) = dropped.get_mut(&key(route)) else {
                    continue;
                };
                let at = same.iter().position(|dropped| dropped == route);
                if let Some(at) = at {
                    tell(Change::DelRoute(same.remove(at)));
                }
            }
            tell(Change::DelAddress(*address));
        }
        self.steps.append(&mut steps);

        self.forget_sources(gone);
        let is_ipv4 = |a: &Address| a.addr.is_ipv4();
        if gone.iter().any(is_ipv4) && !self.config.addresses_of(index).any(is_ipv4) {
            // A route with another way stays while that way is open, and one
            // that names a nexthop object as long as that is there.
            let up = self.up_besides(index);
            self.sweep_routes(true, move |route| {
                let own = route.dst.addr().is_ipv4() && route.nexthop() == 0;
                let mut hops = route.several().iter();
                own && route.passes(index) && hops.all(|hop| !up.contains(&hop.oif))
            });
            self.sweep(Sweep::Hops {
                oif: index,
                v6: false,
            });
        }
    }

    /// Forgets those of the addresses `gone` that no interface has any more
    /// as the source of routes. An IPv4 route of the main table goes with the
    /// source it prefers, and an IPv6 one stays without.
    fn forget_sources(&mut self, gone: &Pieces<Address>) {
        let mut lost = set_of(gone.iter().map(|a| a.addr));
        for held in self.config.addresses.iter() {
            lost.remove(&held.addr);
        }
        if lost.is_empty() {
            return;
        }
        let lost = Arc::new(lost);
        let gone = lost.clone();
        self.sweep_routes(false, move |route| {
            let prefers = route.prefsrc.is_some_and(|source| gone.contains(&source));
            route.table == table::MAIN && route.dst.addr().is_ipv4() && prefers
        });
        for (route, _) in self.config.timed_routes.iter_mut() {
            route.prefsrc = route.prefsrc.filter(|source| !lost.contains(source));
        }
        self.sweep(Sweep::Sources(lost));
    }

    /// The interfaces besides `index` that are up.
    fn up_besides(&self, index: u32) -> BTreeSet<u32> {
        let links = self.config.links.iter();
        let up = links.filter(|link| link.is_up() && link.index() != index);
        up.map(Link::index).collect()
    }

    /// Refreshing a tentative address must not announce it before DAD.
    fn changed_lifetime(&mut self, address: Address) {
        if address.flags & address_flags::TENTATIVE == 0 {
            self.tell(Change::NewAddress(address));
        } else {
            self.dirty = true;
        }
    }

    /// Gives `address` new lifetimes and flags.
    pub fn update_address(&mut self, address: Address) -> Result<(), Errno> {
        let held = self
            .config
            .addresses
            .iter_mut()
            .find(|a| a.same(&address))
            .ok_or(Errno::EADDRNOTAVAIL)?;
        const KEPT: u32 = address_flags::SECONDARY
            | address_flags::NOPREFIXROUTE
            | address_flags::TENTATIVE
            | address_flags::DADFAILED
            | address_flags::OPTIMISTIC
            | address_flags::STABLE_PRIVACY;
        if address.flags & address_flags::MANAGETEMPADDR != 0
            && (held.temporary.is_some() || held.prefix_len != 64)
        {
            return Err(Errno::EINVAL);
        }
        let managed = held.flags & address_flags::MANAGETEMPADDR != 0;
        held.flags = address.flags & !KEPT | held.flags & KEPT;
        held.valid_until = address.valid_until;
        held.preferred_until = address.preferred_until;
        let changed = *held;
        self.changed_lifetime(changed);
        if changed.flags & address_flags::MANAGETEMPADDR != 0 {
            self.manage_temporary(changed, inet::now());
        } else if managed {
            self.remove_temporary(&changed);
        }
        Ok(())
    }

    /// Adds `route` as `RTM_NEWROUTE` with `flags` would.
    pub fn add_route(&mut self, route: Route, flags: Insert) -> Result<(), Errno> {
        self.settle(route.table, route.dst);
        let inserted = self
            .config
            .routes
            .insert(route, flags)
            .map_err(|err| match err {
                route::Error::Exists => Errno::EEXIST,
                route::Error::NotFound => Errno::ENOENT,
                route::Error::Full => Errno::ENOSPC,
            })?;
        if let Some(route) = inserted {
            self.tell(Change::NewRoute(route));
        }
        Ok(())
    }

    /// Adds a route the kernel brings itself. Another interface may have one
    /// like it, to the same subnet: both stay, the older one first. Nothing
    /// changes if the very same route is there.
    fn add_kernel_route(&mut self, route: Route) {
        let _ = self.add_route(route, Insert::APPEND);
    }

    /// Deletes the first route `selector` matches: `ESRCH` if none does.
    pub fn delete_route(&mut self, selector: &Selector) -> Result<Route, Errno> {
        self.settle(selector.table, selector.dst);
        let deleted = self.config.routes.delete(selector);
        let route = deleted.map_err(|_| Errno::ESRCH)?;
        self.forget_ends(route.table, route.dst, |timed| *timed == route);
        self.tell(Change::DelRoute(route.clone()));
        Ok(route)
    }

    /// Takes in a router advertisement from `router` on interface
    /// `index`: its default route and the prefixes it says are on the link
    /// or forms addresses in, for as long as it says (RFC 4861 section 6.3.4
    /// and RFC 4862 section 5.5.3).
    pub fn router_advert(
        &mut self,
        index: u32,
        router: Ipv6Addr,
        advert: &RouterAdvert,
        now: net::Instant,
    ) {
        let Some(link) = self.config.link(index).cloned() else {
            return;
        };
        if !link.is_up() || !link.conf6.hears_routers() {
            return;
        }
        let on = |setting| link.conf6.get(setting) != 0;
        if let Ok(current) = self.link_mut(index) {
            if on(V6::AcceptRaDefrtr) && advert.hop_limit != 0 {
                current.conf6.set(V6::HopLimit, i32::from(advert.hop_limit));
            }
            if let Some(mtu) = advert
                .mtu
                .filter(|&mtu| on(V6::AcceptRaMtu) && (1280..=link.mtu as u32).contains(&mtu))
            {
                current.conf6.set(V6::Mtu, mtu as i32);
            }
            self.dirty = current.conf6 != link.conf6 || self.dirty;
        }
        let any = Prefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).expect("a prefix");
        let mut default = Route {
            gateway: Some(IpAddr::V6(router)),
            oif: index,
            metric: V6_ROUTER_METRIC,
            protocol: protocol::RA,
            ..Route::new(table::MAIN, any, RouteKind::Unicast)
        };
        if on(V6::AcceptRaRtrPref) {
            default.set_preference(advert.preference);
        }
        if on(V6::AcceptRaDefrtr) {
            self.set_timed_route(default, u32::from(advert.lifetime), now);
        }
        if !on(V6::AcceptRaPinfo) {
            return;
        }
        for prefix in &advert.prefixes {
            let addr = IpAddr::V6(prefix.prefix);
            if prefix.prefix.is_multicast() || scope_of(addr) == scope::LINK || prefix.len > 128 {
                continue;
            }
            let Some(dst) = Prefix::masked(addr, prefix.len) else {
                continue;
            };
            let valid = until(now, prefix.valid);
            if prefix.on_link {
                let route = Route {
                    oif: index,
                    metric: V6_PREFIX_METRIC,
                    ..Route::new(table::MAIN, dst, RouteKind::Unicast)
                };
                self.set_timed_route(route, prefix.valid, now);
            }
            let formed = slaac::from_prefix(prefix, link.interface.mac);
            let Some(formed) = formed.filter(|_| on(V6::Autoconf)) else {
                continue;
            };
            let stable = (link.conf6.get(V6::AddrGenMode) >= 2)
                .then(|| self.stable_address(&link, formed, 0))
                .flatten();
            let formed = IpAddr::V6(stable.unwrap_or(formed));
            let preferred = until(now, prefix.preferred);
            let is_it = |a: &Address| a.ifindex == index && a.addr == formed;
            let at = self.config.addresses.iter().position(is_it);
            if let Some(at) = at {
                let mut address = self.config.addresses[at];
                if address.flags & address_flags::PERMANENT != 0 {
                    continue;
                }
                address.valid_until = slaac::renew_valid(address.valid_until, valid, now);
                address.preferred_until = preferred;
                if prefix.preferred == 0 {
                    address.flags |= address_flags::DEPRECATED;
                } else {
                    address.flags &= !address_flags::DEPRECATED;
                }
                if self.config.addresses[at] != address {
                    self.config.addresses[at] = address;
                    self.changed_lifetime(address);
                }
                self.manage_temporary(address, now);
            } else if prefix.valid > 0 {
                if !self.config.room_for_address(&link) {
                    continue;
                }
                let address = Address {
                    flags: address_flags::MANAGETEMPADDR
                        | if self.config.optimistic(&link)
                            && advert.source.is_some()
                            && self.config.conf6.all.get(V6::Forwarding) == 0
                        {
                            address_flags::OPTIMISTIC
                        } else {
                            0
                        }
                        | if stable.is_some() {
                            address_flags::STABLE_PRIVACY
                        } else {
                            0
                        }
                        | if prefix.preferred == 0 {
                            address_flags::DEPRECATED
                        } else {
                            0
                        },
                    protocol: address_protocol::ROUTER,
                    valid_until: valid,
                    preferred_until: preferred,
                    ..Address::permanent(index, link.interface.name, formed, prefix.len)
                };
                self.assign_address(&link, address, now);
            }
        }
    }

    /// Removes the default route that `router` on interface `index` advertised,
    /// as it is no router any more (RFC 4861 section 7.2.5).
    pub fn forget_router(&mut self, index: u32, router: IpAddr) {
        let mut routes = self.config.timed_routes.iter();
        let route = routes.find(|(route, _)| is_default_by(route, index, router));
        if let Some(selector) = route.map(|(route, _)| like(route)) {
            let _ = self.delete_route(&selector);
        }
    }

    /// Ends `route`, which is in the table, `after` as many seconds.
    pub fn set_route_end(&mut self, route: Route, after: Option<u32>, now: net::Instant) {
        let like = like(&route);
        self.forget_ends(route.table, route.dst, |timed| like.matches(timed));
        if let Some(seconds) = after {
            self.note_end(route, seconds, now);
        }
        self.dirty = true;
    }

    /// Puts an advertised `route` in the table, or in its place among the others
    /// if it is there, for `seconds` from `now`, for good when they are all ones;
    /// none removes it.
    fn set_timed_route(&mut self, route: Route, seconds: u32, now: net::Instant) {
        let selector = like(&route);
        self.forget_ends(route.table, route.dst, |timed| selector.matches(timed));
        self.settle(selector.table, selector.dst);
        let present = self.config.routes.has(&selector);
        if seconds == 0 {
            if present {
                let _ = self.delete_route(&selector);
            }
            return;
        }
        if !present {
            let learned = self.config.timed_routes.iter();
            if learned.filter(|(r, _)| r.oif == route.oif).count() >= MAX_ADVERTISED_ROUTES {
                return;
            }
            self.add_kernel_route(route.clone());
        } else if let Some(route) = self.config.routes.prefer(&selector, route.preference()) {
            self.tell(Change::NewRoute(route));
        }
        self.note_end(route, seconds, now);
        self.dirty = true;
    }

    /// Ends what was advertised until `now`: addresses whose valid
    /// lifetime ran out go, those whose preferred one did are deprecated,
    /// and routes go, some at a time: the next deadline is over already while
    /// there are more.
    pub fn expire(&mut self, now: net::Instant) {
        self.run_dad(now);
        self.regenerate(now);
        let ended: Pieces<Address> = self
            .config
            .addresses
            .iter()
            .filter(|a| a.valid_until.is_some_and(|until| until <= now))
            .copied()
            .collect();
        self.remove_addresses(ended.iter().copied());
        for address in self.config.addresses.iter_mut() {
            if address.flags & address_flags::DEPRECATED == 0
                && address.preferred_until.is_some_and(|until| until <= now)
            {
                address.flags |= address_flags::DEPRECATED;
                self.steps
                    .push_back(Step::Tell(Box::new(Change::NewAddress(*address))));
            }
        }
        let mut ended = Pieces::new();
        self.config.timed_routes.edit(0, |(route, until)| {
            if ended.len() == TAKES {
                Edit::Stop
            } else if until.is_some_and(|until| until <= now) {
                ended.push(route.clone());
                Edit::Remove
            } else {
                Edit::Keep
            }
        });
        self.dirty |= !ended.is_empty();
        for route in ended.iter() {
            // It may have gone in another way.
            let _ = self.delete_route(&like(route));
        }
    }
}

/// Whether `route` is the default one that `router` on interface `index`
/// advertised.
fn is_default_by(route: &Route, index: u32, router: IpAddr) -> bool {
    route.protocol == protocol::RA
        && route.dst.is_empty()
        && route.oif == index
        && route.gateway == Some(router)
}

/// What picks an advertised `route`, or one that takes its place.
fn like(route: &Route) -> Selector {
    let mut selector = Selector::new(route.table, route.dst);
    selector.oif = Some(route.oif);
    selector.gateway = route.gateway;
    selector.metric = Some(route.metric);
    selector.protocol = Some(route.protocol);
    selector
}

/// When a lifetime of `seconds` from `now` ends; the all-ones lifetime is
/// infinite.
fn until(now: net::Instant, seconds: u32) -> Option<net::Instant> {
    (seconds != u32::MAX).then(|| now + Duration::from_secs(u64::from(seconds)))
}

fn anycast_route(link: &Link, address: &Address) -> Option<Route> {
    let dst = Prefix::new(address.anycast(link)?.into(), 128)?;
    Some(Route {
        oif: link.index(),
        ..Route::new(table::LOCAL, dst, RouteKind::Anycast)
    })
}

/// The routes `address` brings, as Linux's `fib_add_ifaddr` and `addrconf`
/// add them. An address of an interface that is down brings its local
/// route alone, and only if it is an IPv4 one.
fn address_routes(config: &Config, link: &Link, address: &Address) -> Vec<Route> {
    let loopback = link.interface.kind == Kind::Loopback;
    let up = link.is_up();
    let host = |addr: IpAddr| {
        let len = if addr.is_ipv4() { 32 } else { 128 };
        Prefix::new(addr, len).expect("a host prefix")
    };
    let prefix = address.prefix();
    // An advertised address has the prefix route the advertisement put on
    // the link, if any.
    let prefix_route = address.flags & address_flags::NOPREFIXROUTE == 0
        && address.protocol != address_protocol::ROUTER
        && address.temporary.is_none();
    let base = Route {
        oif: link.index(),
        scope: scope::HOST,
        ..Route::new(table::LOCAL, host(address.addr), RouteKind::Local)
    };
    match address.addr {
        IpAddr::V4(_) => {
            let primary = match address.is_secondary() {
                true => config.primary_of(address),
                false => *address,
            };
            let base = Route {
                prefsrc: Some(primary.addr),
                ..base
            };
            let mut routes = vec![base.clone()];
            if !up {
                return routes;
            }
            let broadcast = |addr: Ipv4Addr| Route {
                dst: host(IpAddr::V4(addr)),
                kind: RouteKind::Broadcast,
                scope: scope::LINK,
                ..base.clone()
            };
            let own = address.broadcast.filter(|b| *b != Ipv4Addr::BROADCAST);
            routes.extend(own.map(broadcast));
            // 0.0.0.0/8 is no subnet, and a host address is its own.
            let zero = matches!(prefix.addr(), IpAddr::V4(v4) if v4.octets()[0] == 0);
            let subnet = !zero && address.flags & address_flags::SECONDARY == 0;
            let metric = address.metric;
            if subnet && prefix_route && prefix != host(address.addr) {
                routes.push(if loopback {
                    Route {
                        dst: prefix,
                        metric,
                        ..base.clone()
                    }
                } else {
                    Route {
                        table: table::MAIN,
                        dst: prefix,
                        kind: RouteKind::Unicast,
                        scope: scope::LINK,
                        metric,
                        ..base.clone()
                    }
                });
            }
            if subnet {
                let directed = broadcast_of(prefix).filter(|b| own != Some(*b));
                routes.extend(directed.map(broadcast));
            }
            routes
        }
        IpAddr::V6(_) if !up => Vec::new(),
        IpAddr::V6(_) => {
            let base = Route {
                scope: scope::UNIVERSE,
                ..base
            };
            let mut routes = Vec::new();
            if address.flags & address_flags::TENTATIVE == 0
                || address.flags & address_flags::OPTIMISTIC != 0
            {
                routes.push(base.clone());
            }
            routes.extend(anycast_route(link, address));
            // Linux gives `::1` its local route alone.
            let subnet = prefix_route && address.protocol != address_protocol::LOOPBACK;
            let own = Prefix::masked(address.addr, address.prefix_len).filter(|_| subnet);
            let metric = match address.metric {
                0 => V6_PREFIX_METRIC,
                metric => metric,
            };
            routes.extend(
                own.into_iter()
                    .chain(address.peer.map(host))
                    .map(|dst| Route {
                        table: table::MAIN,
                        dst,
                        kind: RouteKind::Unicast,
                        metric,
                        ..base.clone()
                    }),
            );
            routes
        }
    }
}

/// The configuration of a network namespace.
#[derive(Default)]
pub struct Current {
    published: Published<Config>,
    /// The generation of that.
    generation: AtomicU64,
    /// Taken while `published` is locked.
    rest: IrqSpinLock<Rest>,
    /// Whether some of the routes that go are still in the tables.
    is_sweeping: AtomicBool,
    /// The interfaces that others are still to follow.
    followed: IrqSpinLock<VecDeque<Following>>,
    /// Held by who goes on with the first of them.
    following: Mutex<()>,
    /// A kernel thread goes on with both.
    is_left: AtomicBool,
    armed: IrqSpinLock<Armed>,
}

/// The timer of a configuration.
#[derive(Default)]
struct Armed {
    /// The next address probe, regeneration or expiry, or route expiry.
    next: Option<TimerKey>,
    /// Nothing runs out, as whoever listens for it stands still or is not
    /// there yet.
    is_held: bool,
}

impl Net {
    /// Publishes the first configuration, with `lo` down. It has the IPv4
    /// settings of the first namespace, and the IPv6 ones every first one
    /// starts with, as on Linux.
    pub(super) fn start(&self, mut lo: Link) {
        let first = Net::INITIAL.config();
        let mut config = Config {
            generation: 1,
            last_index: LOOPBACK,
            conf4: first.conf4,
            ..Config::default()
        };
        lo.conf4 = config.conf4.of_new();
        lo.conf6.set(V6::Mtu, lo.mtu as i32);
        lo.conf6.set(V6::AcceptDad, -1);
        lo.conf6.set(V6::UseTempaddr, -1);
        config.links.push(lo);
        self.config.generation.store(1, Ordering::Release);
        self.config.published.lock().publish(config);
    }

    /// Leaves nothing configured.
    pub(super) fn stop(&self) {
        let _ = self.change(|draft| {
            draft.end();
            Ok::<_, Errno>(())
        });
        if let Some(next) = self.config.armed.lock().next.take() {
            timer::cancel(next);
        }
    }

    /// The configuration as this CPU sees it.
    pub fn config(&self) -> Arc<Config> {
        self.config.published.get().unwrap_or_default()
    }

    /// The generation of [`Net::config`].
    #[inline]
    pub fn generation(&self) -> u64 {
        self.config.generation.load(Ordering::Acquire)
    }

    /// Whether `address` is one of this machine's.
    pub fn is_local(&self, address: IpAddr) -> bool {
        self.config().is_local(address)
    }

    /// Whether `address` is that of everybody on a network of this machine.
    pub fn is_broadcast(&self, address: IpAddr) -> bool {
        address == IpAddr::V4(Ipv4Addr::BROADCAST)
            || self.config().routes.local(address, None) == Some(RouteKind::Broadcast)
    }

    /// The interface that a datagram to `dst` came to, for the sockets it is
    /// for. What this machine sends to an address of its own comes over `lo`,
    /// but counts as come to the interface that has the address.
    #[inline]
    pub fn interface_reached(&self, dst: IpAddr, came_by: u32) -> u32 {
        if came_by != LOOPBACK || ip_is_loopback(dst) {
            return came_by;
        }
        let holder = self.config().routes.interface_of(dst);
        holder.filter(|index| *index != 0).unwrap_or(came_by)
    }

    /// Changes the configuration through `edit`, which builds the next one
    /// from the current one. When it fails, nothing changes.
    pub fn change<T, E: From<Errno>>(
        &self,
        edit: impl FnOnce(&mut Draft) -> Result<T, E>,
    ) -> Result<T, E> {
        self.change_from(None, edit)
    }

    /// [`Net::change`] for the netlink request `origin`.
    pub fn change_from<T, E: From<Errno>>(
        &self,
        origin: Option<Origin>,
        edit: impl FnOnce(&mut Draft) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut edit = Some(edit);
        let mut result = Err(Errno::ENODEV.into());
        let mut edit = |draft: &mut Draft| {
            if let Some(edit) = edit.take() {
                result = edit(draft).and_then(|made| {
                    draft.turn_tunnels()?;
                    Ok(made)
                });
            }
            result.is_ok()
        };
        for effect in self.publish(origin, &mut edit) {
            match effect {
                Effect::Announce(interface, addr) => super::ethernet::announce(&interface, addr),
                Effect::Probe(index, target, nonce) => {
                    super::ethernet::probe(self, index, target, nonce)
                }
                Effect::SolicitRouters(interface) => super::ethernet::solicit_routers(interface),
                Effect::ForgetNeighbors(index) => super::neighbor::flush(self, index),
                Effect::DropWaiting(index) => self.netfilter.queues.drop_of(index),
                Effect::Follow(interface, up) => super::links::changed(interface, up),
                Effect::GoOn(interface, up) => super::links::went_on(&interface, up),
                Effect::ReceiveMode(interface) => set_receive_mode(&interface),
            }
        }
        result
    }

    /// Publishes the configuration as `edit` leaves it, if that says it is
    /// good, and returns what is left to do for it.
    ///
    /// The routes that go with an interface or an address may be many. From
    /// here on whoever reads the configuration finds them gone, so that a
    /// packet takes the way it takes in the end, as on Linux, which first marks
    /// what leads out of the interface as dead and then removes it. One step
    /// of that is made here, and [`Net::finish_sweeps`] or a kernel thread makes
    /// the others. What there is to tell waits for the routes that go before it.
    // Apart, so that the stack does not hold it while others follow.
    #[inline(never)]
    fn publish(
        &self,
        origin: Option<Origin>,
        edit: &mut dyn FnMut(&mut Draft) -> bool,
    ) -> LinkedList<Effect> {
        let (effects, deadline, addresses) = {
            let mut published = self.config.published.lock();
            let Some(current) = published.current() else {
                return LinkedList::new();
            };
            let mut draft = Draft {
                config: current.copied(),
                steps: LinkedList::new(),
                dirty: false,
                effects: LinkedList::new(),
                tunnels: Vec::new(),
            };
            if !edit(&mut draft) || draft.steps.is_empty() && !draft.dirty {
                return LinkedList::new();
            }
            let addresses = self.look_over(&mut draft);
            let deadline = draft.config.next_deadline();
            self.advance(&mut published, draft.config, Some((draft.steps, origin)));
            (draft.effects, deadline, addresses)
        };
        self.leave_work();
        if let Some(deadline) = deadline {
            self.arm_expiry(deadline);
        }
        if addresses {
            inet::netfilter::addresses_changed(self);
        }
        effects
    }

    /// Counts what `draft` changes and adds the effects that follow from that.
    /// Returns whether an interface changed or an address went.
    #[inline(never)]
    fn look_over(&self, draft: &mut Draft) -> bool {
        draft.config.generation += 1;
        let routes = |step: &Step| {
            use Change::*;
            match step {
                Step::Tell(change) => matches!(
                    **change,
                    NewRoute(_) | DelRoute(_) | NewRule(..) | DelRule(..)
                ),
                Step::Sweep => true,
            }
        };
        if draft.steps.iter().any(routes) {
            inet::routes_changed(self);
        }
        let mut addresses = false;
        for step in &draft.steps {
            let Step::Tell(change) = step else {
                continue;
            };
            match &**change {
                Change::Appeared(_) | Change::DelLink(_) => draft.config.link_changes += 1,
                Change::NewAddress(_) | Change::DelAddress(_) => {
                    draft.config.address_changes += 1;
                }
                _ => {}
            }
            addresses |= matches!(
                **change,
                Change::Link(_) | Change::DelLink(_) | Change::DelAddress(_)
            );
            // A new IPv6 address also changes its solicited-node filter.
            let index = match &**change {
                Change::NewAddress(address) | Change::DelAddress(address) => address.ifindex,
                Change::Link(index) => *index,
                Change::DelLink(link) => {
                    self.inet.groups.forget(self, link.index());
                    continue;
                }
                _ => continue,
            };
            let told = |effect: &Effect| matches!(effect, Effect::ReceiveMode(card) if card.index == index);
            let Some(link) = draft.config.link(index) else {
                continue;
            };
            if matches!(link.interface.what(), What::Card) && !draft.effects.iter().any(told) {
                let card = link.interface.clone();
                draft.effects.push_back(Effect::ReceiveMode(card));
            }
        }
        addresses
    }

    /// Makes one step of the sweeps of `config`, publishes it, and tells what
    /// can be told by then of `steps` and of what waited before them.
    fn advance(
        &self,
        published: &mut Publisher<Config>,
        mut config: Box<Config>,
        steps: Option<(LinkedList<Step>, Option<Origin>)>,
    ) {
        let mut rest = self.config.rest.lock();
        rest.extend(steps);
        let told = go_on(&mut config.routes, &mut rest);
        let is_sweeping = !rest.is_empty();
        self.config
            .is_sweeping
            .store(is_sweeping, Ordering::Release);
        drop(rest);
        let generation = config.generation;
        published.publish(config);
        self.config.generation.store(generation, Ordering::Release);
        if let Some(config) = published.current() {
            for (changes, origin) in &told {
                announce(self, config, changes, *origin);
            }
        }
    }

    /// Makes one more step of the sweeps, if they are not over. No packet
    /// goes another way for it, so what is known of routes stays good.
    fn sweep_on(&self) {
        let mut published = self.config.published.lock();
        if self.config.is_sweeping.load(Ordering::Acquire) {
            if let Some(config) = published.current().map(|config| config.copied()) {
                self.advance(&mut published, config, None);
            }
        }
    }

    /// Has no packet come in by the links that `which` picks, or go out by them
    /// for a socket, whoever reads the configuration from here on. Nobody is
    /// told, as the interfaces stay what they are. Returns what others still
    /// have while they work with an earlier configuration.
    pub(super) fn close(&self, which: impl Fn(&Link) -> bool) -> Weak<()> {
        let mut earlier = Weak::new();
        self.mark(|config| {
            earlier = Arc::downgrade(&mem::take(&mut config.era));
            which
        });
        earlier
    }

    /// Ends what [`Net::close`] began.
    pub(super) fn open(&self) {
        self.mark(|_| |_: &Link| false);
    }

    /// Publishes the configuration with those links closed that `begin` has a
    /// function pick, and no others.
    fn mark<F: Fn(&Link) -> bool>(&self, begin: impl FnOnce(&mut Config) -> F) {
        let mut published = self.config.published.lock();
        let Some(current) = published.current() else {
            return;
        };
        let mut config = current.copied();
        let is_closed = begin(&mut config);
        config.links.edit(0, |link| {
            let mark = match is_closed(link) {
                true => flags::QUIET,
                false => 0,
            };
            Edit::Replace(Link {
                flags: link.flags & !flags::QUIET | mark,
                ..link.clone()
            })
        });
        config.generation += 1;
        self.advance(&mut published, config, None);
    }

    /// Writes a setting of `net.ipv6.conf` for a program. One that every interface
    /// gets goes to some of them at a time, as there may be very many and each
    /// can lose or get addresses and routes. They get what all have by then, so
    /// that the last of several programs leaves its value everywhere.
    pub fn configure_v6(&self, whose: Whose, setting: V6, value: i32) -> Result<(), Errno> {
        let change = |draft: &mut Draft| draft.configure_v6(whose, setting, value);
        self.between_sweeps(|| self.change(change))?;
        let mut next = (whose == Whose::All && setting.is_everywhere()).then_some(0);
        while let Some(from) = next {
            let change = |draft: &mut Draft| draft.configure_some_v6(from, setting);
            next = self.between_sweeps(|| self.change(change))?;
            sched::reschedule_if_needed();
        }
        Ok(())
    }

    /// Makes a change for a program. The routes that go are out of the tables
    /// before it, so that programs that keep changing something do not add up
    /// what is left, and after it, so that the program can hear of all that
    /// went before its answer. The caller holds no lock: others may have the CPU
    /// between two steps.
    pub fn between_sweeps<T>(&self, change: impl FnOnce() -> T) -> T {
        self.finish_sweeps();
        let result = change();
        self.finish_sweeps();
        result
    }

    fn finish_sweeps(&self) {
        check_unlocked();
        while self.config.is_sweeping.load(Ordering::Acquire) || self.follow_on() {
            self.sweep_on();
            sched::reschedule_if_needed();
        }
    }

    /// Has a few more follow an interface, unless all have. The caller may
    /// wait.
    fn follow_on(&self) -> bool {
        let _following = self.config.following.lock();
        let first = self.config.followed.lock().pop_front();
        let Some(mut first) = first else {
            return false;
        };
        if !first.go_on(time::now() + above::LONGEST) {
            self.config.followed.lock().push_front(first);
        }
        true
    }

    /// Leaves it to who finishes the change, or to a kernel thread, to have
    /// more follow an interface of this namespace.
    pub(super) fn follow_later(&self, following: Following) {
        self.config.followed.lock().push_back(following);
        self.leave_work();
    }

    /// Leaves what is not over to a kernel thread, as the caller may be an
    /// interrupt or hold a lock.
    fn leave_work(&self) {
        let current = &self.config;
        let is_followed = || !current.followed.lock().is_empty();
        if (current.is_sweeping.load(Ordering::Acquire) || is_followed())
            && !current.is_left.swap(true, Ordering::AcqRel)
        {
            work::orphan(Arc::new(Sweeping {
                net: self.clone(),
                place: work::Place::new(),
            }));
        }
    }

    /// Announces that something about link `index` changed which is not in
    /// the configuration, such as its carrier.
    pub(super) fn link_changed(&self, index: u32) {
        let mut published = self.config.published.lock();
        if let Some(config) = published.current().map(|config| config.copied()) {
            let probes = config.addresses_of(index).any(|a| a.dad.is_some());
            let cut = (config.link(index)).is_some_and(|link| !link.interface.carrier());
            let by = |nexthop: &Nexthop| nexthop.oif() == Some(index);
            let cut = cut && !config.nexthops.list(by).is_empty();
            let steps = LinkedList::from([Step::Tell(Box::new(Change::Link(index)))]);
            self.advance(&mut published, config, Some((steps, None)));
            if cut || probes {
                drop(published);
                let _ = self.change(|draft| {
                    if cut {
                        draft.flush_nexthops(index);
                    }
                    draft.carrier_changed(index)
                });
            }
        }
    }

    /// Takes most of those addresses of link `index` that `which` picks, if
    /// there are many, and lets others run in between. The caller, who holds no
    /// lock, takes the rest in one change with what they go with.
    pub(super) fn thin_addresses(
        &self,
        index: u32,
        origin: Option<Origin>,
        which: impl Fn(&Address) -> bool,
    ) {
        let many = |config: &Config| {
            let mut picked = config.addresses_of(index).filter(|a| which(a));
            picked.nth(ADDRESSES).is_some()
        };
        while many(&self.config()) {
            let _ = self.change_from(origin, |draft| {
                let picked = draft.config.addresses_of(index).filter(|a| which(a));
                let some = picked.take(ADDRESSES).copied().collect();
                draft.withdraw(index, &some);
                Ok::<_, Errno>(())
            });
            self.finish_sweeps();
            sched::reschedule_if_needed();
        }
    }

    /// Takes most of the addresses that go with `primary`, as
    /// [`Net::thin_addresses`] does.
    pub(super) fn thin_secondaries(&self, primary: &Address, origin: Option<Origin>) {
        if primary.addr.is_ipv4() && !primary.is_secondary() {
            let subnet = primary.identity().1;
            self.thin_addresses(primary.ifindex, origin, |address| {
                address.is_secondary() && address.identity().1 == subnet
            });
        }
    }

    fn arm_expiry(&self, deadline: net::Instant) {
        let at = inet::kernel_instant(deadline);
        let mut armed = self.config.armed.lock();
        if armed.is_held || armed.next.is_some_and(|key| key.deadline() <= at) {
            return;
        }
        if let Some(old) = armed.next.take() {
            timer::cancel(old);
        }
        armed.next = Some(timer::arm(at, Arc::new(Expiration(self.clone()))));
    }

    /// Has no address and no route run out until [`Net::release_expiry`]. One
    /// may still do so until the configuration changes once more.
    pub fn hold_expiry(&self) {
        self.config.armed.lock().is_held = true;
    }

    /// Ends what ran out meanwhile, which those who listen by now hear of.
    pub fn release_expiry(&self) {
        // Whoever publishes a configuration sees this, or this sees that one.
        self.config.armed.lock().is_held = false;
        if let Some(next) = self.config().next_deadline() {
            self.arm_expiry(next);
        }
    }
}

/// Tells `interface`'s card which frames its link is asked for. Two calls
/// that change that may come here in either order: each tells the card what
/// the configuration says by then, so the last leaves it right.
pub(crate) fn set_receive_mode(interface: &Interface) {
    static TELLING: IrqSpinLock<()> = IrqSpinLock::new(());
    let Some(device) = interface.device() else {
        return;
    };
    let _telling = TELLING.lock();
    if let Some(link) = interface.net.config().link(interface.index) {
        device.set_receive_mode(
            link.promiscuity > 0 || link.unicast > 0,
            link.all_multicast > 0 || interface.above().is_some(),
        );
    }
}

/// The network namespace shares one timer across all interfaces.
struct Expiration(Net);

impl Expiry for Expiration {
    fn expire(self: Arc<Self>, key: TimerKey) {
        {
            let mut armed = self.0.config.armed.lock();
            if armed.next == Some(key) {
                armed.next = None;
            }
        }
        let _ = self.0.change(|draft| {
            // Only here, with the configuration locked, it stays as it is.
            if self.0.config.armed.lock().is_held {
                return Err(Errno::EBUSY);
            }
            draft.expire(inet::now());
            Ok(())
        });
        // If the earliest address went away or was refreshed, the old
        // deadline can pass without publishing anything to rearm the timer.
        if let Some(next) = self.0.config().next_deadline() {
            self.0.arm_expiry(next);
        }
    }
}

/// The sweeps of a namespace that a kernel thread goes on with, one step at a
/// time, so that other work it has does not wait for all of them.
struct Sweeping {
    net: Net,
    place: work::Place,
}

impl Work for Sweeping {
    fn run(self: Arc<Self>, _: By) {
        self.net.sweep_on();
        self.net.follow_on();
        self.net.config.is_left.store(false, Ordering::Release);
        self.net.leave_work();
    }

    fn place(&self) -> Pin<&work::Place> {
        // SAFETY: each is made in an `Arc`, which it never leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }
}
