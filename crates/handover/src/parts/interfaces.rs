//! The interfaces of the network, each with what somebody set of it.

use alloc::vec::Vec;

use crate::wire::{bits, fields, Bytes};

fields! {
    /// What all interfaces of a network namespace have together. A kernel that
    /// does not find that of the initial one has `lo` as it makes that, and
    /// cards that nobody set anything of.
    pub struct Interfaces {
        /// The number of its network namespace.
        pub net: u32,
        /// The number that the last one got.
        pub last_number: u32,
        /// `net.ipv4.conf.all` and `net.ipv6.conf.all`.
        pub all: InterfaceSettings,
        /// The same of `default`, which a new interface starts with.
        pub new: InterfaceSettings,
        /// `net.ipv6.conf.default.stable_secret`.
        pub secret: Option<[u8; 16]>,
    }

    /// `lo`, a card, a [`TunDevice`](super::TunDevice), a
    /// [`MadeInterface`](super::MadeInterface) or a
    /// [`WireguardDevice`](super::WireguardDevice).
    pub struct Interface {
        /// The number of its network namespace.
        pub net: u32,
        pub number: u32,
        pub name: Bytes,
        /// None for `lo`, and for one that is in no slot.
        pub card: Option<Card>,
        pub marks: InterfaceMarks,
        pub mtu: u32,
        /// The hardware address that somebody chose.
        pub address: Option<[u8; 6]>,
        pub group: u32,
        pub alias: Bytes,
        pub queue_len: u32,
        /// The hardware addresses of `SIOCADDMULTI`.
        pub groups: Vec<[u8; 6]>,
        pub settings: InterfaceSettings,
        pub secret: Option<[u8; 16]>,
        /// By how many seconds temporary addresses end sooner than they may.
        pub desync: Option<u32>,
        /// How often it found its link, and lost it.
        pub carrier_changes: [u32; 2],
        pub counts: InterfaceCounts,
    }

    /// By what the next kernel knows a card again.
    pub struct Card {
        /// Where it is, as a path below `/sys` without the numbers that change
        /// with the order in which devices are found.
        pub place: Bytes,
        /// The address that it was made with, if it has one.
        pub address: Option<[u8; 6]>,
    }

    /// The numbers under `net.ipv4.conf` and `net.ipv6.conf`, in the order that
    /// the crate `net` has them. One more of them needs a new version of each
    /// section that has these.
    pub struct InterfaceSettings {
        pub v4: [i32; 19],
        /// A bit for each that somebody set, so that it does not follow
        /// `default` any more.
        pub chosen4: u64,
        pub v6: [i32; 28],
        pub chosen6: u64,
    }

    /// As `/proc/net/dev` has them.
    pub struct InterfaceCounts {
        pub received: InterfaceTraffic,
        pub received_multicast: u64,
        pub sent: InterfaceTraffic,
    }

    pub struct InterfaceTraffic {
        pub packets: u64,
        pub bytes: u64,
        pub errors: u64,
        pub dropped: u64,
    }
}

bits! {
    /// The flags are those of `SIOCSIFFLAGS`.
    pub struct InterfaceMarks: u32 {
        UP = 1,
        PROMISCUOUS = 1 << 1,
        ALL_MULTICAST = 1 << 2,
        /// It is asked for no address, and asks for none.
        NO_ARP = 1 << 3,
        MULTICAST = 1 << 4,
        /// The segments that the card receives are merged.
        MERGES = 1 << 5,
        /// A card that is down and has no queues for what it sends, as it was
        /// never up, or as somebody took them away since. It gets some as it
        /// comes up.
        AWAITS_QUEUES = 1 << 6,
    }
}
