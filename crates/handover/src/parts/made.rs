//! Interfaces that somebody made of others or of nothing: bridges, VLANs,
//! `macvlan` and `dummy`.

use alloc::{boxed::Box, vec::Vec};

use crate::wire::{bits, choices, fields, Field};

fields! {
    /// An interface that is neither `lo` nor a card nor a
    /// [`TunDevice`](super::TunDevice), which has what all
    /// [interfaces](super::Interface) have as well.
    pub struct MadeInterface {
        /// The number of its network namespace.
        pub net: u32,
        /// The number of the interface.
        pub interface: u32,
        /// The hardware address.
        pub address: [u8; 6],
        pub has_carrier: bool,
        pub is: MadeOf,
    }

    /// Another interface, which may be in another network namespace.
    pub struct InterfacePlace {
        pub net: u32,
        pub interface: u32,
    }

    pub struct Vlan {
        /// The interface that its frames go by.
        pub lower: InterfacePlace,
        /// The ethertype of the tag, and the number in it.
        pub protocol: u16,
        pub id: u16,
        /// `VLAN_FLAG_*`
        pub flags: u32,
        /// Somebody chose the hardware address, which is the lower one's else.
        pub has_own_address: bool,
    }

    pub struct Macvlan {
        pub lower: InterfacePlace,
        /// `MACVLAN_MODE_*`
        pub mode: u32,
    }

    /// A bridge without its ports and stations, which are in sections of their
    /// own.
    pub struct Bridge {
        /// The numbers of `IFLA_BR_*` in the order that the kernel has them.
        /// One more of them needs a new version.
        pub settings: [u64; 34],
        /// The VLANs that its own interface is in.
        pub vlans: PortVlans,
        /// The hardware address in its name in the spanning tree. None before
        /// it has had a port.
        pub address: Option<[u8; 6]>,
        /// Somebody chose the address or the MTU, which follow the ports else.
        pub has_own_address: bool,
        pub has_own_mtu: bool,
        /// None for one whose ports are all open and that speaks to no other.
        pub tree: Option<BridgeTree>,
    }

    /// The VLANs that a port of a bridge is in.
    pub struct PortVlans {
        /// That of frames without a tag, or 0 for none.
        pub untagged: u16,
        /// In their order, and none in two of them.
        pub ranges: Vec<VlanRange>,
    }

    pub struct VlanRange {
        pub first: u16,
        pub last: u16,
        /// Their frames leave without a tag.
        pub leaves_untagged: bool,
    }

    /// What a bridge knows of the spanning tree. Times are in ns, and points in
    /// time those of `CLOCK_MONOTONIC`.
    pub struct BridgeTree {
        /// The bridge still speaks. One that does not has a port that is to
        /// open.
        pub speaks: bool,
        pub is_up: bool,
        /// Those of the root: how long what a neighbor said counts, how often
        /// the root speaks, and how long a port listens and then learns.
        pub max_age: u64,
        pub hello_time: u64,
        pub forward_delay: u64,
        /// The name of the root, what the way there costs, and the number of
        /// the port that leads there, or 0 on the root.
        pub root: [u8; 8],
        pub cost: u32,
        pub root_port: u16,
        /// The root says that the tree changed.
        pub is_changing: bool,
        /// This bridge saw it change.
        pub has_seen_change: bool,
        /// When it speaks next, tells the root of a change once more, and takes
        /// a change to be over.
        pub hello: Option<u64>,
        pub notice: Option<u64>,
        pub settled: Option<u64>,
    }

    /// A port of a bridge, which is an interface of the same namespace.
    pub struct BridgePort {
        /// The number of the network namespace.
        pub net: u32,
        /// The number of the bridge's interface.
        pub bridge: u32,
        /// The number of the port, which the stations are told apart by.
        pub number: u16,
        pub interface: u32,
        /// `BR_STATE_*`
        pub state: u8,
        pub marks: BridgePortMarks,
        /// The other numbers of `IFLA_BRPORT_*`, as those of a [`Bridge`].
        pub settings: [u64; 13],
        pub vlans: PortVlans,
        /// Of a bridge that has a [`BridgeTree`].
        pub tree: Option<BridgePortTree>,
    }

    /// What is said of the spanning tree on the link of a port.
    pub struct BridgePortTree {
        /// The root, what the way there costs, and the bridge and its port that
        /// say so.
        pub root: [u8; 8],
        pub cost: u32,
        pub bridge: [u8; 8],
        pub port: u16,
        /// When the root said it.
        pub since: u64,
        /// The next message acknowledges a notice.
        pub acknowledges: bool,
        /// A message waits until it may speak again.
        pub is_pending: bool,
        /// When what the neighbor said is too old, the port goes on towards
        /// forwarding, and it may speak again.
        pub aged: Option<u64>,
        pub forward: Option<u64>,
        pub hold: Option<u64>,
    }

    /// Where a bridge knows stations to be. All of one are in some sections,
    /// one after the other, as each has [so many](BridgeStations::MOST) at the
    /// most.
    pub struct BridgeStations {
        /// The number of the network namespace.
        pub net: u32,
        /// The number of the bridge's interface.
        pub bridge: u32,
        /// In the order of their VLANs and addresses.
        pub stations: Vec<BridgeStation>,
    }

    pub struct BridgeStation {
        /// Its VLAN, or 0 if that does not matter.
        pub vlan: u16,
        pub address: [u8; 6],
        /// The number of the port, or 0 for the bridge itself.
        pub port: u16,
        pub is: StationIs,
        /// It stays at its port wherever it is heard.
        pub is_sticky: bool,
        /// It is there because an interface has the address.
        pub is_automatic: bool,
        /// When it was heard last, and when a frame was for it, in ns of
        /// `CLOCK_MONOTONIC`.
        pub heard: u64,
        pub used: u64,
    }
}

choices! {
    pub enum MadeOf {
        0 => Nothing,
        1 => Vlan(Vlan),
        2 => Macvlan(Macvlan),
        3 => Bridge(Box<Bridge>),
        /// An end of a `veth`, whose other end is there.
        4 => Veth(InterfacePlace),
    }

    pub enum StationIs {
        /// A frame came from it.
        0 => Learned,
        /// Somebody put it there, but it ages.
        1 => Added,
        2 => Static,
        /// Its address is one of this machine.
        3 => Local,
    }
}

bits! {
    pub struct BridgePortMarks: u32 {
        HAIRPIN = 1,
        LEARNING = 1 << 1,
        FLOOD = 1 << 2,
        MULTICAST_FLOOD = 1 << 3,
        BROADCAST_FLOOD = 1 << 4,
        ISOLATED = 1 << 5,
        LOCKED = 1 << 6,
        /// It was up and had its link.
        WORKS = 1 << 7,
        /// Somebody chose the cost of the way by it, which follows its speed
        /// else.
        HAS_OWN_COST = 1 << 8,
    }
}

impl MadeOf {
    /// The interface that it stands on.
    pub fn lower(&self) -> Option<&InterfacePlace> {
        match self {
            Self::Vlan(vlan) => Some(&vlan.lower),
            Self::Macvlan(macvlan) => Some(&macvlan.lower),
            Self::Nothing | Self::Bridge(_) | Self::Veth(_) => None,
        }
    }
}

impl BridgeStations {
    /// The most stations that one section has room for.
    pub const MOST: usize = (crate::section::MOST_BYTES - Self::LEAST) / BridgeStation::LEAST;
}
