//! In which network namespace something is.

use alloc::vec::Vec;

use super::{
    BridgePort, BridgeStations, GroupReports, Interface, InterfaceAddress, Interfaces,
    LegacyTables, MadeInterface, MulticastRouters, Neighbor, Nexthop, PacketFilter, Route,
    RouteRule, Routing, Setting, TimedRoute, TrackedConnections, TransmitQueue, TunDevice,
    WireguardDevice, WireguardPeer, WireguardPrefixes,
};
use crate::wire::fields;

fields! {
    /// What belongs to a network namespace as a whole. One that has neither has
    /// no section.
    pub struct NetNamespace {
        pub net: u32,
        /// By what numbers messages in it name others, in the order of these.
        pub others: Vec<KnownNet>,
        /// The files that have another value in it than the kernel gave them,
        /// all below `net`. Those of the first namespace are sections of their
        /// own.
        pub settings: Vec<Setting>,
    }

    /// A network namespace that has a number in another one, or in itself.
    pub struct KnownNet {
        pub number: u32,
        pub net: u32,
    }
}

/// Something whose sections are in the order of their network namespaces.
pub trait InNet {
    /// The number of the namespace, or [`INITIAL`](super::INITIAL).
    fn net(&self) -> u32;
}

macro_rules! in_nets {
    ($($name:ident)*) => {
        $(impl InNet for $name {
            fn net(&self) -> u32 {
                self.net
            }
        })*
    };
}

in_nets! {
    NetNamespace Interfaces Interface TunDevice MadeInterface BridgePort
    BridgeStations InterfaceAddress Routing Nexthop Route RouteRule Neighbor
    PacketFilter LegacyTables TrackedConnections WireguardDevice WireguardPeer
    WireguardPrefixes TransmitQueue MulticastRouters GroupReports
}

impl InNet for TimedRoute {
    fn net(&self) -> u32 {
        self.route.net
    }
}

/// Those of `all` that are in the network namespace `net`.
pub fn of_net<T: InNet>(all: &[T], net: u32) -> &[T] {
    let (_, from) = all.split_at(all.partition_point(|at| at.net() < net));
    let (own, _) = from.split_at(from.partition_point(|at| at.net() == net));
    own
}
