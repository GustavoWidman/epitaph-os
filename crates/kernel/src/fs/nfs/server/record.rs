//! What a server knows this kernel by, on its way to the next one, which goes
//! on as the same client.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use abi::Errno;
use handover::{
    parts::{NfsBackSlot, NfsClient, NfsSession, NfsState},
    Why,
};
use nfs::{
    callback::{KnownCall, KnownCalls, MOST_OPERATIONS, MOST_SLOTS},
    client::{Client, Known, KnownSession, Standing},
    handle::StateId,
    locks::{KnownLocks, LockId, LockRoom},
    opens::{KnownOpen, OpenId, Room},
    slots::{self, KnownSlots},
    status::Status,
};

use super::{now, Held, Pause, Place, Server};
use crate::{
    kexec::{
        memory::{bytes_of, list_of},
        programs::refused,
    },
    namespace::NetNs,
};

// A record that has more than its checks allow would be refused.
const _: () = assert!(slots::MOST <= NfsSession::SLOTS);
const _: () = assert!(MOST_SLOTS <= NfsSession::BACK_SLOTS);
const _: () = assert!(MOST_OPERATIONS <= NfsBackSlot::STATUSES);

const NO_ROOM: Why = Why::Value("more than the client has room for");

pub fn state_of(state: StateId) -> NfsState {
    NfsState {
        sequence: state.sequence,
        other: state.other,
    }
}

pub fn state_from(left: &NfsState) -> StateId {
    StateId {
        sequence: left.sequence,
        other: left.other,
    }
}

impl Server {
    /// The network that leads to the server.
    pub fn net(&self) -> &NetNs {
        &self.net
    }

    /// What it knows this kernel by. It has paused, and owes nothing.
    pub fn recorded(&self) -> Result<NfsClient, Errno> {
        let known = {
            let state = self.state.lock();
            let is_whole = state.pause == Pause::Reached && !state.is_over;
            let is_settled = state.client.standing() == Standing::Settled;
            state.client.known().filter(|_| is_whole && is_settled)
        };
        let known = known.ok_or_else(|| refused(&"an NFS server that is not at rest"))?;
        // Without `..`, as whoever adds a field has to see to it here.
        let Known {
            client,
            sequence,
            scope,
            lease,
            renewed,
            session,
            old_session,
        } = known;
        Ok(NfsClient {
            name: bytes_of(&self.name)?,
            verifier: self.verifier,
            number: client,
            sequence,
            scope,
            next_owner: self.next_name.load(Ordering::Relaxed),
            lease,
            renewed,
            session: session.as_ref().map(session_of).transpose()?,
            old_session,
        })
    }

    /// The server of the last kernel that `left` this. It has no thread before
    /// [`Server::begin`], and nobody may ask it for anything.
    pub fn arrived(left: &NfsClient, place: Place, net: NetNs) -> Result<Arc<Server>, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let NfsClient {
            name,
            verifier,
            number,
            sequence,
            scope,
            next_owner,
            lease,
            renewed,
            session,
            old_session,
        } = left;
        let known = Known {
            client: *number,
            sequence: *sequence,
            scope: *scope,
            lease: *lease,
            renewed: *renewed,
            session: session.as_ref().map(session_from),
            old_session: *old_session,
        };
        let client = Client::go_on(now(), &known).map_err(|_| Errno::ENOMEM)?;
        Server::with(client, place, net, name.0.clone(), *verifier, *next_owner)
    }

    /// Makes room for so many opens and owners of locks, for a client that has
    /// none.
    pub fn make_room(&self, opens: usize, locks: usize) -> Result<(), Errno> {
        let opens = Room::new(opens).map_err(|_| Errno::ENOMEM)?;
        let locks = LockRoom::new(locks).map_err(|_| Errno::ENOMEM)?;
        // Not freed under the lock.
        let _old = {
            let mut state = self.state.lock();
            (state.client.grow(opens), state.client.grow_locks(locks))
        };
        Ok(())
    }

    pub fn go_on_with(&self, known: &KnownOpen) -> Result<OpenId, Why> {
        self.state.lock().client.go_on_with(known).ok_or(NO_ROOM)
    }

    /// One more opening of `open`, which a [close](Server::close) ends.
    pub fn join(&self, open: OpenId, access: u32) {
        self.state.lock().client.join(open, access);
    }

    pub fn go_on_with_locks(&self, known: &KnownLocks) -> Result<LockId, Why> {
        let id = self.state.lock().client.go_on_with_locks(known);
        id.ok_or(NO_ROOM)
    }

    /// Has the locks with this `name` be those of `held`.
    pub fn has_locks(&self, name: u64, held: Arc<Held>) {
        self.locks.lock().insert(name, held);
    }

    /// Whose locks the server knows by `name`.
    pub fn locks_with(&self, name: u64) -> Option<Arc<Held>> {
        self.locks.lock().get(&name).cloned()
    }

    /// The first open at the [place](OpenId::place) `from` or behind it.
    pub fn next_open(&self, from: u32) -> Option<(OpenId, KnownOpen)> {
        self.state.lock().client.next_open(from)
    }

    /// The first locks at the [place](LockId::place) `from` or behind it.
    pub fn next_locks(&self, from: u32) -> Option<(LockId, KnownLocks)> {
        self.state.lock().client.next_locks(from)
    }
}

fn session_of(session: &KnownSession) -> Result<NfsSession, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let KnownSession {
        id,
        slots:
            KnownSlots {
                sequences,
                count,
                limit,
                calls,
            },
        calls: back,
    } = session;
    let mut slots = list_of(*count as usize)?;
    slots.extend_from_slice(&sequences[..*count as usize]);
    let mut calls_back = list_of(back.count as usize)?;
    for KnownCall { sequence, statuses } in &back.slots[..back.count as usize] {
        let mut left = list_of(statuses.len())?;
        left.extend(statuses.iter().flatten().map(|status| status.0));
        calls_back.push(NfsBackSlot {
            sequence: *sequence,
            statuses: left,
        });
    }
    Ok(NfsSession {
        id: *id,
        calls: *calls,
        slots,
        limit: *limit,
        back: calls_back,
    })
}

/// The record has been checked, so that everything has its place.
fn session_from(left: &NfsSession) -> KnownSession {
    // Without `..`, as whoever adds a field has to see to it here.
    let NfsSession {
        id,
        calls,
        slots,
        limit,
        back,
    } = left;
    let mut known = KnownSession {
        id: *id,
        slots: KnownSlots {
            sequences: [0; slots::MOST],
            count: slots.len() as u32,
            limit: *limit,
            calls: *calls,
        },
        calls: KnownCalls {
            count: back.len() as u32,
            ..KnownCalls::default()
        },
    };
    known.slots.sequences[..slots.len()].copy_from_slice(slots);
    for (own, NfsBackSlot { sequence, statuses }) in known.calls.slots.iter_mut().zip(back) {
        own.sequence = *sequence;
        for (own, status) in own.statuses.iter_mut().zip(statuses) {
            *own = Some(Status(*status));
        }
    }
    known
}
