//! In which network namespace something is.

use super::{
    Interface, InterfaceAddress, Interfaces, Neighbor, Nexthop, PacketFilter, Route, RouteRule,
    Routing, TimedRoute, TrackedConnections, TunDevice,
};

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
    Interfaces Interface TunDevice InterfaceAddress Routing Nexthop Route RouteRule Neighbor
    PacketFilter TrackedConnections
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
