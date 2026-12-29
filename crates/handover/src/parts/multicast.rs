//! What a host and the routers on a link have told each other of multicast
//! groups with IGMP and MLD. Which groups a socket is in is with the socket.

use alloc::vec::Vec;

use super::Host;
use crate::wire::fields;

fields! {
    /// What is known of the routers on an interface in one family, as their
    /// queries said it. One of which nobody has said anything has no such
    /// section.
    pub struct MulticastRouters {
        /// The number of the network namespace that the interface is in.
        pub net: u32,
        pub interface: u32,
        pub is_v6: bool,
        /// Until when there is one of IGMPv1, and one of IGMPv2 or MLDv1.
        pub oldest_until: u64,
        pub older_until: u64,
        /// How often they are told of a change, or 0 if none has said.
        pub robustness: u8,
        /// How long it is from one query to the next, or 0 if none has said.
        pub interval: u64,
    }

    /// What routers have heard of a group of an interface, or are still to hear,
    /// that nobody can tell from who is in the group.
    pub struct GroupReports {
        pub net: u32,
        pub interface: u32,
        pub group: Host,
        /// Whether the last report to a router of an older version came from this
        /// machine, which has to tell it when the group is left.
        pub is_last: bool,
        pub less: Option<WantsLess>,
    }

    /// An interface wants less of a group than routers know of.
    pub struct WantsLess {
        /// How often they are still to be told.
        pub repeats: u8,
        /// The sources that it does not want any more. Without any the routers
        /// are told all that it still wants, or that it left the group.
        pub sources: Vec<Host>,
    }
}

impl MulticastRouters {
    /// The longest time between two queries that one can say, in nanoseconds.
    pub const LONGEST: u64 = 31_744 * 1_000_000_000;
}
