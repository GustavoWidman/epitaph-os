//! Peers in the record: their keys, where they are, and when something is due
//! with them.
//!
//! Two packets that were sealed with one key and one counter give the key
//! away. So a key is left in one step that takes its counter with it: whatever
//! this kernel still seals afterwards has a lower one, and nothing gets another
//! until [`Peer::stay`] says that no other kernel ever has the key.
//!
//! A handshake that is under way ends with this kernel, so that none of its
//! secrets is in a record. The next kernel starts another one at once.

use alloc::{sync::Arc, vec::Vec};
use core::{sync::atomic::Ordering, time::Duration};

use abi::Errno;
use handover::parts::{
    SecretKey, WireguardEndpoint, WireguardPeer, WireguardSession, WireguardTimers,
};
use net::Instant;
use wireguard::{
    handshake::Handshake,
    peer::{LeftSession, LeftSessions, Peer as Core},
    timers::{LeftTimers, Timers},
    transport::LeftKey,
};

use super::{Endpoint, Peer, Shaking, State};
use crate::{
    inet::{
        self,
        record::{address, address_again, host, host_again},
    },
    kexec::memory::list_of,
    netdev::wireguard::{
        record::{secret_again, secret_left},
        Wireguard,
    },
    time::nanos,
};

/// The most keys that a peer shares: the one that opens what came before, and
/// the two of each other session.
const MOST_KEYS: usize = 5;

impl Peer {
    /// Leaves the peer, which has this `place` at the interface, to the next
    /// kernel. Says how many packets wait for a key as well.
    pub fn recorded(
        &self,
        (net, interface): (u32, u32),
        place: u32,
    ) -> Result<(WireguardPeer, u64), Errno> {
        let Self {
            id: _,
            key,
            device: _,
            shaking,
            state,
            // Nothing is left to do.
            jobs: _,
            crypt: _,
            shake: _,
            received,
            sent,
        } = self;
        let shaking = shaking.lock();
        let Shaking {
            handshake,
            // A cookie only counts for two minutes, and the peer gives another.
            signer: _,
            index: _,
        } = &*shaking;
        let (latest, last_accepted) = handshake.accepted_last();
        let preshared = secret_left(handshake.preshared())?;
        // No memory is asked for under the lock of the state.
        let mut keys = list_of(MOST_KEYS)?;
        for _ in 0..MOST_KEYS {
            keys.push(SecretKey::zeroes().map_err(|_| Errno::ENOMEM)?);
        }
        let mut state = state.lock();
        let State {
            core,
            endpoint,
            // No packet is under way.
            sending: _,
            receiving: _,
            drain_sealed: _,
            drain_opened: _,
            opens: _,
            queued: _,
            last_handshake,
            armed: _,
            gone: _,
        } = &mut *state;
        let packets = core.waiting().filter(|batch| batch.packet.is_some());
        let waiting = packets.map(|batch| batch.messages).sum();
        let left = core.leave().map(|secret| {
            let mut key = keys.pop().expect("a peer has no more keys");
            random::copy_key(key.bytes_mut(), &secret[..]);
            key
        });
        let LeftSessions {
            previous,
            current,
            next,
        } = left;
        let own = WireguardPeer {
            net,
            interface,
            place,
            key: *key,
            preshared,
            endpoint: endpoint.as_ref().map(endpoint_left),
            latest,
            last_accepted: last_accepted.map(|at| at.0),
            last_handshake: nanos(*last_handshake),
            received: received.load(Ordering::Relaxed),
            sent: sent.load(Ordering::Relaxed),
            timers: timers_left(core.timers.leave()),
            previous: previous.map(session_left),
            current: current.map(session_left),
            next: next.map(session_left),
        };
        Ok((own, waiting))
    }

    /// Goes on with the peer, as no other kernel does.
    pub fn stay(&self) {
        self.state.lock().core.stay();
    }

    /// The peer `left`, whose keys `device` knows from here on. It rests until
    /// it is [started](Peer::start).
    pub fn arrived(device: Arc<Wireguard>, left: &WireguardPeer) -> Result<Arc<Peer>, Errno> {
        let WireguardPeer {
            net: _,
            interface: _,
            place,
            key,
            preshared,
            endpoint,
            latest,
            last_accepted,
            last_handshake,
            received,
            sent,
            timers,
            previous,
            current,
            next,
        } = left;
        let last = last_accepted.map(Instant);
        let preshared = secret_again(preshared);
        let sessions = LeftSessions {
            previous: previous.as_ref().map(session_again),
            current: current.as_ref().map(session_again),
            next: next.as_ref().map(session_again),
        };
        let timers = Timers::again(timers_again(timers), inet::now());
        let handshake = Handshake::again(*key, preshared, *latest, last);
        let state = State {
            core: Core::again(sessions, timers),
            endpoint: endpoint.as_ref().map(endpoint_again),
            last_handshake: Duration::from_nanos(*last_handshake),
            ..State::default()
        };
        let peer = Peer::with(device, (*place).into(), *key, handshake, state);
        peer.received.store(*received, Ordering::Relaxed);
        peer.sent.store(*sent, Ordering::Relaxed);
        let keys: Vec<_> = peer.state.lock().core.keys().cloned().collect();
        for key in &keys {
            peer.indexes().agree(&peer, key);
        }
        Ok(peer)
    }
}

fn endpoint_left(endpoint: &Endpoint) -> WireguardEndpoint {
    let Endpoint {
        address: at,
        source,
        interface,
    } = endpoint;
    WireguardEndpoint {
        address: address(*at),
        source: source.map(host),
        interface: *interface,
    }
}

fn endpoint_again(left: &WireguardEndpoint) -> Endpoint {
    let WireguardEndpoint {
        address,
        source,
        interface,
    } = left;
    Endpoint {
        address: address_again(address),
        source: source.as_ref().map(host_again),
        interface: *interface,
    }
}

fn session_left(left: LeftSession<SecretKey>) -> WireguardSession {
    let LeftSession { key, end } = left;
    let LeftKey {
        initiator,
        local,
        remote,
        born,
        sending,
        receiving,
        next,
    } = key;
    WireguardSession {
        is_initiator: initiator,
        local,
        remote,
        born: born.0,
        sending,
        receiving,
        next,
        end,
    }
}

fn session_again(left: &WireguardSession) -> LeftSession<wireguard::Secret<32>> {
    let WireguardSession {
        is_initiator,
        local,
        remote,
        born,
        sending,
        receiving,
        next,
        end,
    } = left;
    LeftSession {
        key: LeftKey {
            initiator: *is_initiator,
            local: *local,
            remote: *remote,
            born: Instant(*born),
            sending: sending.as_ref().map(secret_again),
            receiving: secret_again(receiving),
            next: *next,
        },
        end: *end,
    }
}

fn timers_left(left: LeftTimers) -> WireguardTimers {
    let LeftTimers {
        interval,
        retry,
        keepalive,
        unanswered,
        wipe,
        persistent,
        retries,
        last_handshake,
        asked_late,
    } = left;
    let at = |due: Option<Instant>| due.map(|due| due.0);
    WireguardTimers {
        interval: interval.map(nanos),
        retry: at(retry),
        keepalive: at(keepalive),
        unanswered: at(unanswered),
        wipe: at(wipe),
        persistent: at(persistent),
        retries,
        last_message: at(last_handshake),
        asked_late,
    }
}

fn timers_again(left: &WireguardTimers) -> LeftTimers {
    let WireguardTimers {
        interval,
        retry,
        keepalive,
        unanswered,
        wipe,
        persistent,
        retries,
        last_message,
        asked_late,
    } = left;
    let at = |due: &Option<u64>| due.map(Instant);
    LeftTimers {
        interval: interval.map(Duration::from_nanos),
        retry: at(retry),
        keepalive: at(keepalive),
        unanswered: at(unanswered),
        wipe: at(wipe),
        persistent: at(persistent),
        retries: *retries,
        last_handshake: at(last_message),
        asked_late: *asked_late,
    }
}
