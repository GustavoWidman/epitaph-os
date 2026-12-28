//! Sockets for the datagrams of one protocol of the Internet.

use alloc::vec::Vec;

use super::{Host, JoinedGroup, Nameless, PathMtu, SocketOptions};
use crate::wire::fields;

fields! {
    /// A raw socket, or one for echo requests of ICMP.
    pub struct RawSocket {
        pub number: u32,
        /// The number of its network namespace.
        pub net: u32,
        pub file: Nameless,
        pub is_v6: bool,
        pub protocol: u8,
        /// It sends echo requests alone and gets the replies to them, for which a
        /// program needs no privilege.
        pub is_ping: bool,
        /// Its place among all of these. Of several with one `ident` the last one
        /// gets the replies.
        pub place: u32,
        pub options: SocketOptions,
        /// The other groups of who opened it.
        pub groups: Vec<u32>,
        /// The control group that it was made in, whose programs see its packets.
        pub control_group: u64,
        pub local: Option<Host>,
        /// A program chose `local`, which else is there while it has a peer.
        pub has_chosen_address: bool,
        pub remote: Option<Host>,
        /// What the echo requests carry, or 0 as long as there is none.
        pub ident: u16,
        /// `IP_HDRINCL` and `IPV6_HDRINCL`.
        pub brings_header: bool,
        /// `IPV6_CHECKSUM`: where the checksum is in what it sends and receives.
        pub checksum_at: Option<u32>,
        /// `ICMP_FILTER` and `ICMP6_FILTER`: the types with a set bit do not get
        /// to it.
        pub blocked_types: [u32; 8],
        /// As that of a [`UdpSocket`](super::UdpSocket), and so are those that
        /// follow.
        pub last_read: Option<Option<u64>>,
        pub error: u32,
        pub path: Option<PathMtu>,
        pub joined: Vec<JoinedGroup>,
        pub waiting: u64,
    }
}
