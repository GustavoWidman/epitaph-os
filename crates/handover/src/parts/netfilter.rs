//! The packet filter: which packets a machine takes, sends and passes on.

use alloc::vec::Vec;

use crate::wire::{fields, Bytes};

fields! {
    /// A part of the filter of the network. The parts follow each other, and all
    /// of them together say what it is.
    pub struct PacketFilter {
        /// The ports of the netlink sockets that tables belong to, which go with
        /// those. Only the first part has any.
        pub owners: Vec<u32>,
        /// How many bytes of memory it takes to make this part.
        pub memory: u64,
        /// Whole messages, which only the filter itself reads.
        pub messages: Bytes,
    }
}

fields! {
    /// A part of the connections that the filter knows of. The parts follow each
    /// other, and all of them together say which there are.
    pub struct TrackedConnections {
        /// How many bytes of memory it takes to make this part.
        pub memory: u64,
        /// What only the filter itself reads.
        pub connections: Bytes,
    }
}
