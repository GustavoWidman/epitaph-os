//! Sockets for datagrams of the Internet, with the queues of what came to them
//! and of what they are told of the datagrams that they sent.

use alloc::vec::Vec;

use super::{Address, Holder, Host, Nameless, PortHold, SocketOptions};
use crate::wire::{fields, Bytes, Field};

fields! {
    /// A socket of UDP.
    pub struct UdpSocket {
        pub number: u32,
        /// The number of its network namespace.
        pub net: u32,
        pub file: Nameless,
        /// Of IPv6, which may take datagrams of IPv4 too.
        pub is_v6: bool,
        pub options: SocketOptions,
        /// The other groups of who opened it.
        pub groups: Vec<u32>,
        /// The control group that it was made in, whose programs see its packets.
        pub control_group: u64,
        /// What it is bound to. Without a port it is an address alone.
        pub local: Option<Address>,
        /// There if it has a port.
        pub hold: Option<UdpHold>,
        /// A program chose the port and not the kernel.
        pub has_chosen_port: bool,
        /// Whom `connect` named.
        pub remote: Option<Address>,
        /// The address that it is bound to again without a peer, if that gave it
        /// another one.
        pub wildcard: Option<Host>,
        /// `SHUT_RD` and `SHUT_WR`.
        pub is_read_shut: bool,
        pub is_write_shut: bool,
        /// How many datagrams it had no room for.
        pub drops: u64,
        /// `UDP_SEGMENT`, or 0.
        pub segment: u16,
        /// `UDP_GRO` and `UDP_CORK`.
        pub takes_batches: bool,
        pub is_corked: bool,
        /// The number of the next datagram whose time of leaving it is told.
        pub next_sent: u32,
        /// For `SIOCGSTAMP`: there once a program read a datagram, and with the
        /// time on the wall clock when that came, if it had one.
        pub last_read: Option<Option<u64>>,
        /// What `SO_ERROR` takes, or 0.
        pub error: u32,
        /// What `IPV6_RECVPATHMTU` has yet to tell.
        pub path: Option<PathMtu>,
        /// In the order of their groups, and then of their interfaces.
        pub joined: Vec<JoinedGroup>,
        /// How many bytes its datagrams have, which are in sections of their own.
        pub waiting: u64,
    }

    /// The port that a socket has.
    pub struct UdpHold {
        /// The address that a datagram has to be for, which is not always the one
        /// that programs see.
        pub host: Host,
        pub port: PortHold,
    }

    /// Whom a datagram was too long for, and what the way there takes.
    pub struct PathMtu {
        pub to: Address,
        pub mtu: u32,
    }

    /// A multicast group that a socket is in, on one interface.
    pub struct JoinedGroup {
        pub interface: u32,
        pub group: Host,
        /// Whether it takes what comes from the sources alone, and not from all
        /// others.
        pub is_include: bool,
        pub sources: Vec<Host>,
    }

    /// Datagrams that wait in a socket. There may be several of these for one,
    /// one after the other, as each has [so many](Datagrams::MOST) at the most.
    /// The bytes of all datagrams of a socket follow each other in
    /// [`Waiting`](super::Waiting).
    pub struct Datagrams {
        pub socket: Holder,
        pub datagrams: Vec<Datagram>,
    }

    pub struct Datagram {
        pub len: u32,
        pub from: Address,
        pub arrival: DatagramArrival,
    }

    /// What a program can be told of a packet besides what is in it.
    pub struct DatagramArrival {
        pub to: Host,
        /// The port that it was sent to, or 0 for a protocol without any.
        pub port: u16,
        pub priority: u32,
        pub mark: u32,
        /// How many datagrams the socket had had no room for.
        pub drops: u32,
        pub interface: u32,
        pub hops: u8,
        pub type_of_service: u8,
        /// The length of each datagram, if it is several that came as one.
        pub segment: Option<u16>,
        /// The length of the longest piece that it came in, or 0 if it came
        /// whole.
        pub fragment: u32,
        /// When it came, on the wall clock.
        pub at: Option<u64>,
    }

    /// An entry of the error queue of a socket, `MSG_ERRQUEUE`. Those of one
    /// socket are in their order.
    pub struct SentDatagram {
        pub socket: Holder,
        /// What is known of the datagram.
        pub data: Bytes,
        pub told: Vec<ControlMessage>,
        /// Where it went, unless this tells when it left.
        pub to: Option<Address>,
        /// How the ICMP message came that this is of.
        pub arrival: Option<DatagramArrival>,
        /// The error that this brought to `SO_ERROR`, or 0.
        pub error: u32,
    }

    /// As `struct cmsghdr` has it.
    pub struct ControlMessage {
        pub level: u32,
        pub kind: u32,
        pub data: Bytes,
    }
}

impl Datagrams {
    /// The most datagrams that one section has room for.
    pub const MOST: usize = {
        // With two addresses of IPv6, and two values that may not be there.
        let largest = Datagram::LEAST + 2 * 16 + u16::LEAST + u64::LEAST;
        (crate::section::MOST_BYTES - Holder::LEAST - u32::LEAST) / largest
    };
}
