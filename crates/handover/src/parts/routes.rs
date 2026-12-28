//! The addresses of the interfaces, and what says where packets go.

use alloc::vec::Vec;

use super::Host;
use crate::wire::{bits, choices, fields, Bytes};

fields! {
    /// What belongs to no single route of a network namespace.
    pub struct Routing {
        /// The number of its network namespace.
        pub net: u32,
        /// The number that the last nexthop got whose request had none.
        pub last_nexthop: u32,
    }

    /// An address of an interface. They follow each other as the interface has
    /// them, which says which one packets are sent from.
    pub struct InterfaceAddress {
        /// The number of its network namespace.
        pub net: u32,
        /// The number of the interface.
        pub interface: u32,
        pub host: Host,
        pub prefix_len: u8,
        /// The other end of a link that has two, of which the prefix is then.
        pub peer: Option<Host>,
        pub broadcast: Option<[u8; 4]>,
        /// The name of the interface, or another one that begins with it.
        pub label: Bytes,
        pub scope: u8,
        /// `IFA_F_*`.
        pub flags: u32,
        /// `IFA_PROTO`.
        pub protocol: u8,
        /// The metric of the route to the prefix, or 0 for the usual one.
        pub metric: u32,
        pub valid_until: Option<u64>,
        pub preferred_until: Option<u64>,
        pub temporary: Option<TemporaryAddress>,
        /// How many before this one another machine had.
        pub attempt: i32,
        /// The kernel is asking whether another machine has it. The next one
        /// begins anew with that.
        pub is_in_question: bool,
    }

    /// What a random address has that is there for some time only.
    pub struct TemporaryAddress {
        /// The one that it stands for.
        pub public: [u8; 16],
        pub created: u64,
        /// When the next one takes its place.
        pub replaced_at: Option<u64>,
    }

    /// The addresses that begin with the first `len` bits of `host`, whose
    /// others are 0.
    pub struct RoutePrefix {
        pub host: Host,
        pub len: u8,
    }

    /// A route. Those to one prefix follow each other as lookups try them.
    pub struct Route {
        /// The number of its network namespace.
        pub net: u32,
        pub table: u32,
        pub to: RoutePrefix,
        /// `RTN_*`.
        pub kind: u8,
        pub type_of_service: u8,
        pub way: RouteWay,
        /// The address that packets are sent from.
        pub source: Option<Host>,
        pub metric: u32,
        /// `RTPROT_*`.
        pub protocol: u8,
        /// `RT_SCOPE_*`.
        pub scope: u8,
        /// `ICMPV6_ROUTER_PREF_*`, 0 for one of IPv4.
        pub preference: u8,
        /// `RTAX_*`, each at its number.
        pub metrics: Option<[u32; 18]>,
    }

    pub struct RouteHop {
        pub gateway: Option<Host>,
        /// The number of the interface, or 0 for none.
        pub interface: u32,
        /// The gateway is on the link, whatever the routes say.
        pub is_on_link: bool,
        pub weight: u16,
    }

    /// A route that ends by itself, or that a router tells of. It is one of a
    /// table, but for the hops that others added there.
    pub struct TimedRoute {
        pub route: Route,
        pub until: Option<u64>,
    }

    /// `ip nexthop`.
    pub struct Nexthop {
        /// The number of its network namespace.
        pub net: u32,
        pub number: u32,
        pub is_v6: bool,
        /// `RTPROT_*`.
        pub protocol: u8,
        pub way: NexthopWay,
    }

    pub struct NexthopMember {
        /// The number of a nexthop that is no group.
        pub nexthop: u32,
        pub weight: u16,
    }

    /// `ip rule`. Those of IPv4 come first, each family's in their order.
    pub struct RouteRule {
        /// The number of its network namespace.
        pub net: u32,
        pub priority: u32,
        pub from: Option<RoutePrefix>,
        pub to: Option<RoutePrefix>,
        /// The names of the interfaces that a packet comes in and goes out by.
        /// There may be none that is called so.
        pub comes_by: Option<Bytes>,
        pub leaves_by: Option<Bytes>,
        pub type_of_service: u8,
        pub mark: u32,
        pub mask: u32,
        /// The first one and the last one of each range.
        pub users: Option<[u32; 2]>,
        pub transport: u8,
        pub source_ports: Option<[u16; 2]>,
        pub ports: Option<[u16; 2]>,
        pub marks: RuleMarks,
        pub action: RuleAction,
        /// Passes over what has a prefix of this length or a shorter one.
        pub passes_over: Option<u32>,
        /// `RTPROT_*`.
        pub protocol: u8,
    }

    /// What somebody said of another machine on a link. What the kernel found
    /// out itself, the next one asks for again.
    pub struct Neighbor {
        /// The number of its network namespace.
        pub net: u32,
        /// The number of the interface.
        pub interface: u32,
        pub host: Host,
        pub is: NeighborIs,
    }
}

impl Route {
    /// `RTN_THROW`, the last of the kinds that there are from 1 on.
    pub const LAST_KIND: u8 = 9;
    /// Medium, high and low.
    pub const PREFERENCES: [u8; 3] = [0, 1, 3];
}

choices! {
    pub enum RouteWay {
        /// One hop at least.
        0 => Hops(Vec<RouteHop>),
        /// The number of a nexthop, where the hops are.
        1 => Nexthop(u32),
    }

    pub enum NexthopWay {
        0 => Hop(RouteHop),
        /// It drops what it gets.
        1 => Nowhere,
        2 => Group(Vec<NexthopMember>),
    }

    /// `FR_ACT_*`.
    pub enum RuleAction {
        /// The table.
        1 => Lookup(u32),
        /// The priority of a later rule.
        2 => Goto(u32),
        3 => Nothing,
        6 => Drop,
        7 => Unreachable,
        8 => Prohibit,
    }

    pub enum NeighborIs {
        /// `NUD_PERMANENT`, at that hardware address.
        0 => Permanent([u8; 6]),
        /// `NUD_NOARP`, the same.
        1 => NoArp([u8; 6]),
        /// This machine answers for it.
        2 => AnsweredFor,
    }
}

bits! {
    pub struct RuleMarks: u32 {
        V6 = 1,
        /// It is for the packets that the rest is not for.
        IS_INVERTED = 1 << 1,
    }
}
