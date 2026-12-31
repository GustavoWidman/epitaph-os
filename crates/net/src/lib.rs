//! TCP/IP as pure state machines: the wire formats of IPv4, IPv6, ICMP,
//! ICMPv6, UDP and TCP, IPv4 fragments, the errors a host or router sends
//! and their rate limits, and the TCP connection of RFC 9293 with its
//! timers, congestion control and loss recovery. Routes are in tables that
//! rules lead to, and what the network says of a path is kept beside them.
//!
//! Below IP, the link layer of an Ethernet card: Ethernet, ARP and
//! Neighbor Discovery frames, the neighbor cache both resolve through,
//! SLAAC addresses, segmentation of TCP super-segments and partial
//! checksums for a device, the header virtio and TUN devices say so in, the
//! settings of interfaces, and the netlink messages that configure them.
//! A bridge forwards frames between such cards by where it heard each
//! station, and by VLAN, and agrees with others on a tree without loops. A
//! tunnel wraps packets in others.
//!
//! A packet on its way out may hold a part of its socket's send buffer, which
//! it gives back when it is dropped, wherever that is.
//!
//! Nothing here locks, sleeps or reads a clock. The kernel owns the sockets,
//! their locks and the timers, and calls in with the time; the host tests
//! drive two hosts against each other through simulated links.
//!
//! Packet payloads are [`Bytes`]: shared, immutable slices of one buffer, so
//! a segment carries the bytes a program wrote without copying them, and a
//! receiver on the same machine keeps them in its queue as they are.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod bridge;
pub mod budget;
pub mod bytes;
pub mod charge;
pub mod checksum;
pub mod conf;
pub mod diag;
pub mod exception;
pub mod frag;
pub mod gso;
pub mod hash;
pub mod icmp;
pub mod ip;
pub mod map;
pub mod merge;
pub mod multicast;
pub mod neighbor;
pub mod netlink;
pub mod nexthop;
pub mod pieces;
pub mod pile;
pub mod ports;
pub mod route;
pub mod run;
pub mod slaac;
pub mod source;
pub mod spanning_tree;
pub mod tcp;
pub mod time;
pub mod tun;
pub mod tunnel;
pub mod vnet;
pub mod wire;

pub use bytes::{Bytes, Packet, Payload, View};
pub use time::Instant;
