//! TUN and TAP devices, and the openings of `/dev/net/tun` that have them.

use super::Node;
use crate::wire::{bits, fields};

fields! {
    /// An interface whose wire is a program, which has what all
    /// [interfaces](super::Interface) have as well.
    pub struct TunDevice {
        /// The number of its network namespace.
        pub net: u32,
        /// The number of the interface.
        pub interface: u32,
        /// The hardware address, which is zeroes without `IFF_TAP`.
        pub address: [u8; 6],
        pub marks: TunMarks,
        /// `TUNSETVNETHDRSZ`: the length of the header of virtio in front of each
        /// packet, also while there is none.
        pub virtio_header: u32,
        /// `TUNSETOFFLOAD`: `TUN_F_*` of what its program does itself.
        pub offloads: u32,
        /// `TUNSETSNDBUF`
        pub send_buffer: i32,
        /// `TUNSETVNETLE`
        pub is_little_endian: bool,
        /// In Mbit/s, or `SPEED_UNKNOWN`.
        pub speed: u32,
        /// Who may have it open without a privilege.
        pub owner: Option<u32>,
        pub group: Option<u32>,
        pub has_carrier: bool,
    }

    /// What an opening of `/dev/net/tun` reads and writes the packets of.
    pub struct TunQueue {
        pub number: u32,
        /// The number of the network namespace that it was opened in, where the
        /// devices are that it makes.
        pub net: u32,
        /// `TUNSETIFINDEX`: the number for the interface that it makes, or 0 for
        /// any.
        pub wanted: u32,
        /// None as long as it has no device, or when that is gone.
        pub device: Option<TunPlace>,
        /// How many bytes the packets have that nobody read, which are in
        /// sections of their own as those of a packet socket. Each has a link
        /// header in front.
        pub waiting: u64,
    }

    pub struct TunPlace {
        /// The number of the network namespace that the device is in.
        pub net: u32,
        /// The number of the interface.
        pub interface: u32,
        /// Its place among those that take packets, or none while it rests.
        pub place: Option<u16>,
    }

    /// An opening of `/dev/net/tun`.
    pub struct TunOpening {
        pub node: Node,
        /// The number of its [`TunQueue`].
        pub queue: u32,
    }
}

bits! {
    /// `IFF_*` of `TUNSETIFF`. It is a TUN device without `TAP`.
    pub struct TunMarks: u32 {
        TAP = 1 << 1,
        NAPI = 1 << 4,
        NAPI_FRAGS = 1 << 5,
        BACKPRESSURE = 1 << 7,
        MULTI_QUEUE = 1 << 8,
        PERSIST = 1 << 11,
        NO_PI = 1 << 12,
        ONE_QUEUE = 1 << 13,
        VNET_HDR = 1 << 14,
    }
}
