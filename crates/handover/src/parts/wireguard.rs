//! WireGuard interfaces with their peers, and the keys that they share.

use alloc::vec::Vec;
use core::fmt;

use super::{Address, Host, RoutePrefix};
use crate::{
    wire::{fields, Field, Input, Output},
    Why,
};

fields! {
    /// An interface whose packets go sealed over UDP to its
    /// [peers](WireguardPeer), which has what all
    /// [interfaces](super::Interface) have as well.
    pub struct WireguardDevice {
        /// The number of its network namespace.
        pub net: u32,
        /// The number of the interface.
        pub interface: u32,
        /// The number of the network namespace that has its sockets.
        pub origin: u32,
        /// None as long as it is nobody.
        pub private: Option<SecretKey>,
        /// The port of its sockets, or the one that they are to have, or 0 for
        /// any.
        pub port: u16,
        /// The mark that rules see on what its sockets send.
        pub mark: u32,
    }

    /// Those of an interface follow each other in the order in which it got
    /// them.
    pub struct WireguardPeer {
        /// The number of the network namespace that the interface is in.
        pub net: u32,
        /// The number of the interface.
        pub interface: u32,
        /// Its place among the peers of the interface.
        pub place: u32,
        /// Its public key.
        pub key: [u8; 32],
        /// What both know besides their keys, or zeroes.
        pub preshared: SecretKey,
        pub endpoint: Option<WireguardEndpoint>,
        /// The newest time stamp of an initiation that it took from the peer,
        /// and when that was. It takes none that is as old.
        pub latest: [u8; 12],
        pub last_accepted: Option<u64>,
        /// When the last handshake ended, since 1970.
        pub last_handshake: u64,
        /// The bytes that came from the peer and that went there.
        pub received: u64,
        pub sent: u64,
        pub timers: WireguardTimers,
        /// The one before `current`, with which packets may still come.
        pub previous: Option<WireguardSession>,
        /// The one that packets leave with.
        pub current: Option<WireguardSession>,
        /// One that the peer has not used yet, so that it may not have it.
        pub next: Option<WireguardSession>,
    }

    /// Where a peer is.
    pub struct WireguardEndpoint {
        pub address: Address,
        /// The address of this machine that it knows.
        pub source: Option<Host>,
        /// The number of the interface that its packets come by, or 0.
        pub interface: u32,
    }

    /// When something is due with a peer.
    pub struct WireguardTimers {
        /// How long the peer goes without a sign of life at most.
        pub interval: Option<u64>,
        /// An initiation waits for its answer until then.
        pub retry: Option<u64>,
        pub keepalive: Option<u64>,
        pub unanswered: Option<u64>,
        pub wipe: Option<u64>,
        pub persistent: Option<u64>,
        /// How often the last initiation was repeated.
        pub retries: u32,
        /// When the last message of a handshake left.
        pub last_message: Option<u64>,
        /// Whether this side asked for a new key because the last one ends.
        pub asked_late: bool,
    }

    /// The keys that a handshake ended with.
    pub struct WireguardSession {
        /// Whether this side asked for the handshake.
        pub is_initiator: bool,
        /// What messages to this side and to the peer name them by.
        pub local: u32,
        pub remote: u32,
        pub born: u64,
        /// None if nothing leaves with them any more.
        pub sending: Option<SecretKey>,
        pub receiving: SecretKey,
        /// The counter of the next message, which is higher than that of any
        /// that was ever sealed.
        pub next: u64,
        /// The highest counter that came, and one. No message with a lower one
        /// is taken any more.
        pub end: u64,
    }

    /// Some of the addresses that belong to peers of an interface. All of them
    /// are in the order of the places of the peers, and those of a peer in the
    /// order in which it got them.
    pub struct WireguardPrefixes {
        /// The number of the network namespace that the interface is in.
        pub net: u32,
        /// The number of the interface.
        pub interface: u32,
        pub prefixes: Vec<WireguardPrefix>,
    }

    pub struct WireguardPrefix {
        /// The place of the peer.
        pub peer: u32,
        pub to: RoutePrefix,
    }
}

impl WireguardPrefixes {
    /// How many are in a section, but for the last one of an interface.
    pub const MOST: usize = 4096;
}

/// A key of 32 bytes, which are wiped when they go.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey(Vec<u8>);

impl SecretKey {
    const LEN: usize = 32;

    /// One of zeroes.
    pub fn zeroes() -> Result<Self, Why> {
        let mut bytes = Vec::new();
        let room = bytes.try_reserve_exact(Self::LEN);
        room.map_err(|_| Why::NoMemory)?;
        bytes.resize(Self::LEN, 0);
        Ok(Self(bytes))
    }

    pub fn bytes(&self) -> &[u8; Self::LEN] {
        self.0[..].try_into().expect("it has as many")
    }

    pub fn bytes_mut(&mut self) -> &mut [u8; Self::LEN] {
        (&mut self.0[..]).try_into().expect("it has as many")
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        random::wipe(&mut self.0);
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("a key")
    }
}

impl Field for SecretKey {
    const LEAST: usize = Self::LEN;

    fn put(&self, out: &mut Output) -> Result<(), Why> {
        out.add(&self.0)
    }

    fn get(input: &mut Input<'_>) -> Result<Self, Why> {
        let bytes = input.take(Self::LEN)?;
        let mut key = Self::zeroes()?;
        random::copy_key(&mut key.0, bytes);
        Ok(key)
    }
}
