//! The packet filter: which packets a machine takes, sends and passes on.

use alloc::vec::Vec;

use crate::wire::{fields, Bytes};

fields! {
    /// A part of the filter of a network namespace. The parts of one follow
    /// each other, and all of them together say what it is.
    pub struct PacketFilter {
        /// The number of its network namespace.
        pub net: u32,
        /// The ports of the netlink sockets that tables belong to, which go with
        /// those. Only the first part of a filter has any.
        pub owners: Vec<u32>,
        /// How many bytes of memory it takes to make this part.
        pub memory: u64,
        /// Whole messages, which only the filter itself reads.
        pub messages: Bytes,
    }
}

fields! {
    /// A part of the tables of `iptables-legacy` that the filter of a network
    /// namespace has beside its other rules. The parts of one follow each other,
    /// and there are none if it has no such table. The first [`PacketFilter`]
    /// counts their memory.
    pub struct LegacyTables {
        /// The number of its network namespace.
        pub net: u32,
        /// Whole messages, which only the filter itself reads.
        pub messages: Bytes,
    }
}

fields! {
    /// A part of the connections that the filter of a network namespace knows
    /// of. The parts of one follow each other, and all of them together say
    /// which there are.
    pub struct TrackedConnections {
        /// The number of its network namespace.
        pub net: u32,
        /// How many bytes of memory it takes to make this part.
        pub memory: u64,
        /// What only the filter itself reads.
        pub connections: Bytes,
    }
}
