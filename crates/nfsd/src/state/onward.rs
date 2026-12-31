//! How a server goes on in the place of one before it. Clients cannot tell the
//! two apart: whatever they call their sessions, opens and locks by has the
//! place of each in it, so everything keeps its place.
//!
//! What has a client is all there. One that has never had a session is not, and
//! introduces itself again. A lease begins anew, as nobody could be heard in
//! between.
//!
//! The server that goes on may have less room than the one before. It takes all
//! that there is anyway, and nobody gets more until there is room again.
//!
//! Whatever is known here is taken from its struct field by field, so that a new
//! field does not compile before it is said whether the next server has it.

use alloc::vec::Vec;

use nfs::{
    handle::Handle,
    ops::{share, Channel, SessionId, Verifier},
};

use super::{
    clients::{client_bytes, Client, ClientKey, Peer},
    grace::{Grace, Reclaims},
    locks::{locker_bytes, run_bytes, Holding, Locker},
    opens::{open_bytes, Open, LOCKER},
    sessions::{session_bytes, Bound, OpenedSession, Session, Slot},
    with_room, Random, State,
};
use crate::{
    connections::ConnectionId,
    limits::{Limits, CONNECTIONS, SESSIONS},
    table::copied,
    Outcome, Status,
};

/// What a server knows besides its clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Known {
    /// Hashes are made with it, also those that tell a request from another.
    pub secret: [u64; 2],
    /// Goes into the names of states, and the last serial that one got.
    pub instance: u32,
    pub serial: u32,
    /// The last number of an owner of locks.
    pub number: u64,
    pub grace: KnownGrace,
}

/// How far the time is in which clients take back what they had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KnownGrace {
    /// It ends after so many nanoseconds, and after `most` however many still
    /// take something back.
    Open {
        ends: u64,
        most: u64,
    },
    Ending,
    Over,
}

/// A client that has had a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownClient<'a> {
    /// Has its place in it.
    pub id: u64,
    pub name: &'a [u8],
    pub verifier: Verifier,
    pub peer: Peer,
    pub has_reclaimed: bool,
    pub may_be_listed: bool,
    /// The number of its last request for a session, and what it was told.
    pub creation: u32,
    pub created: Option<Outcome<OpenedSession>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownSession {
    /// Has its place in it.
    pub id: SessionId,
    pub client: u32,
    pub fore: Channel,
    pub program: u32,
}

/// A connection that belongs to the session at a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownBinding {
    pub connection: ConnectionId,
    pub session: u32,
    /// The server may call back over it there.
    pub calls_back: bool,
}

/// The last request of a slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KnownSlot<'a> {
    pub sequence: u32,
    /// Whether there was any.
    pub was_used: bool,
    pub request: u64,
    pub kept: Option<&'a [u8]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownOpen<'a, F> {
    pub place: u32,
    pub client: u32,
    pub serial: u32,
    pub sequence: u32,
    pub owner: &'a [u8],
    pub handle: Handle,
    /// To read and to write, as far as `kinds` allows it.
    pub files: [Option<F>; 2],
    /// A bit for each combination of access and denial that was asked for.
    pub kinds: u32,
}

/// An owner of locks on a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownLocker<'a> {
    pub place: u32,
    /// The place of its open, which says whose it is.
    pub open: u32,
    pub serial: u32,
    pub sequence: u32,
    pub owner: &'a [u8],
    /// Stands for it where the locked bytes are known. It has the same one with
    /// each open of the file that it came by.
    pub number: u64,
    /// How many runs of bytes it has.
    pub runs: u32,
}

/// A state that an administrator took from a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownRevoked {
    pub client: u32,
    pub place: u32,
    pub serial: u32,
}

impl<F: Clone> State<F> {
    /// What has to be over before another server can go on in the place of this
    /// one.
    pub fn owed(&self) -> Option<&'static str> {
        let is_busy = |client: &Client| client.busy > 0;
        if self.clients.iter().any(|(_, client)| is_busy(client)) {
            Some("a request")
        } else {
            self.gone.map(|_| "a file that is closed")
        }
    }

    pub fn known(&self, now: u64) -> Known {
        let State {
            secret,
            instance,
            serial,
            number,
            grace,
            // Those of the next server are its own.
            limits: _,
            // All of these are told of below.
            clients: _,
            sessions: _,
            opens: _,
            lockers: _,
            holdings: _,
            revoked: _,
            leaving: _,
            // Is empty: see `owed`.
            gone: _,
            // Follow from the others.
            names: _,
            confirmed: _,
            owners: _,
            shared: _,
            handles: _,
            lockers_by_name: _,
            lockers_by_number: _,
            revoked_by_serial: _,
            used: _,
        } = self;
        let grace = match grace {
            Grace::Open(Reclaims {
                ends,
                most,
                // See `known_before`.
                names: _,
                missing: _,
            }) => KnownGrace::Open {
                ends: ends.saturating_sub(now),
                most: most.saturating_sub(now),
            },
            Grace::Ending => KnownGrace::Ending,
            Grace::Over => KnownGrace::Over,
        };
        Known {
            secret: secret.0,
            instance: *instance,
            serial: *serial,
            number: *number,
            grace,
        }
    }

    /// The names of clients of before the last restart, in order, and whether
    /// they have all back that they want.
    pub fn known_before(&self) -> impl Iterator<Item = (&[u8], bool)> {
        let names = match &self.grace {
            Grace::Open(reclaims) => reclaims.names.as_slice(),
            _ => &[],
        };
        names.iter().map(|(name, is_done)| (&name[..], *is_done))
    }

    /// The names that are still to go off the list.
    pub fn known_leaving(&self) -> impl Iterator<Item = &[u8]> {
        self.leaving.iter().map(Vec::as_slice)
    }

    pub fn known_clients(&self) -> impl Iterator<Item = KnownClient<'_>> {
        let clients = self.clients.iter().map(|(_, client)| client);
        clients.filter_map(Client::known)
    }

    /// The sessions, each with as many slots as it says.
    pub fn known_sessions(
        &self,
    ) -> impl Iterator<Item = (KnownSession, impl Iterator<Item = KnownSlot<'_>>)> {
        let sessions = self.sessions.iter();
        sessions.map(|(_, session)| (session.known(), session.slots.iter().map(Slot::known)))
    }

    /// Which connections belong to which sessions, in the order of these.
    pub fn known_bindings(&self) -> impl Iterator<Item = KnownBinding> + '_ {
        self.sessions.iter().flat_map(|(place, session)| {
            let bound = session.connections.iter();
            bound.map(move |&Bound { id, calls_back }| KnownBinding {
                connection: id,
                session: place,
                calls_back,
            })
        })
    }

    pub fn known_opens(&self) -> impl Iterator<Item = KnownOpen<'_, &F>> {
        let opens = self.opens.iter();
        opens.filter_map(|(place, open)| open.known(place))
    }

    pub fn known_lockers(&self) -> impl Iterator<Item = KnownLocker<'_>> {
        self.lockers.iter().filter_map(|(place, locker)| {
            let holding = self.holdings.get(locker.holding)?;
            locker.known(place, holding)
        })
    }

    pub fn known_revoked(&self) -> impl Iterator<Item = KnownRevoked> + '_ {
        self.revoked.iter().map(|(_, one)| one.known())
    }

    /// Has a connection belong to the session at a place, as it did at the
    /// server before.
    pub fn bind_again(
        &mut self,
        connection: ConnectionId,
        session: u32,
        calls_back: bool,
    ) -> Outcome<()> {
        let session = self.sessions.get_mut(session).ok_or(WRONG)?;
        session.bind(connection, calls_back);
        Ok(())
    }
}

impl Client {
    /// `None` for one that has never had a session.
    fn known(&self) -> Option<KnownClient<'_>> {
        let Client {
            key,
            name,
            verifier,
            peer,
            is_confirmed,
            has_reclaimed,
            may_be_listed,
            creation,
            created,
            // The lease begins anew.
            renewed: _,
            // Is 0: see `owed`.
            busy: _,
            // Follow from its sessions, its opens and what else it has.
            sessions: _,
            opens: _,
            locks: _,
            revoked: _,
            used: _,
        } = self;
        is_confirmed.then_some(KnownClient {
            id: key.id(),
            name,
            verifier: *verifier,
            peer: *peer,
            has_reclaimed: *has_reclaimed,
            may_be_listed: *may_be_listed,
            creation: *creation,
            created: *created,
        })
    }
}

impl Session {
    fn known(&self) -> KnownSession {
        let Session {
            id,
            client,
            fore,
            program,
            // Have iterators of their own.
            slots: _,
            connections: _,
            // Memory counts anew. The answers that are kept are below what counts
            // for them, so there is room for one more.
            spare_is_used: _,
            bytes: _,
            // Begins anew with the lease.
            used: _,
        } = self;
        KnownSession {
            id: *id,
            client: client.place,
            fore: *fore,
            program: *program,
        }
    }
}

impl<F> Open<F> {
    /// `None` for one that is gone.
    fn known(&self, place: u32) -> Option<KnownOpen<'_, &F>> {
        let Open {
            serial,
            client,
            owner,
            handle,
            files,
            kinds,
            sequence,
            // Follow from `kinds`.
            access: _,
            deny: _,
            // Lists that are made again.
            link: _,
            lockers: _,
            // Only one that is gone is in this list.
            next_gone: _,
        } = self;
        Some(KnownOpen {
            place,
            client: client.as_ref()?.place,
            serial: *serial,
            sequence: *sequence,
            owner,
            handle: *handle,
            files: files.each_ref().map(Option::as_ref),
            kinds: *kinds,
        })
    }
}

impl Locker {
    /// `None` for one that is gone.
    fn known(&self, place: u32, holding: &Holding) -> Option<KnownLocker<'_>> {
        let Locker {
            serial,
            client,
            owner,
            number,
            open,
            sequence,
            // The same number stands for it.
            holding: _,
            // A list that is made again.
            next: _,
        } = self;
        let Holding {
            runs,
            // Follows from those with one number.
            lockers: _,
        } = holding;
        // Its open says whose it is.
        client.as_ref()?;
        Some(KnownLocker {
            place,
            open: *open,
            serial: *serial,
            sequence: *sequence,
            owner,
            number: *number,
            runs: *runs,
        })
    }
}

/// What is said of things that do not belong together.
const WRONG: Status = Status::SERVERFAULT;

/// A server that is put together from what the one before knew. Whatever names
/// something else comes after that. An error is `DELAY` without memory, and
/// `SERVERFAULT` for things that no server has.
#[derive(Debug)]
pub struct Arrival<F> {
    state: State<F>,
    now: u64,
}

impl<F: Clone> Arrival<F> {
    pub fn new(limits: Limits, now: u64, known: &Known) -> Arrival<F> {
        let mut state = State::new(limits, known.instance, Random(known.secret));
        state.serial = known.serial;
        state.number = known.number;
        state.grace = match known.grace {
            KnownGrace::Open { ends, most } => Grace::Open(Reclaims {
                names: Vec::new(),
                missing: 0,
                ends: now.saturating_add(ends),
                most: now.saturating_add(most),
            }),
            KnownGrace::Ending => Grace::Ending,
            KnownGrace::Over => Grace::Over,
        };
        Arrival { state, now }
    }

    /// The next one of [`State::known_before`].
    pub fn before(&mut self, name: &[u8], is_done: bool) -> Outcome<()> {
        let Grace::Open(reclaims) = &mut self.state.grace else {
            return Err(WRONG);
        };
        let last = reclaims.names.last();
        if last.is_some_and(|(last, _)| last.as_slice() >= name) {
            return Err(WRONG);
        }
        reclaims.names.try_reserve(1).map_err(|_| Status::DELAY)?;
        reclaims.names.push((copied(name)?, is_done));
        let missing = usize::from(!is_done);
        reclaims.missing = reclaims.missing.saturating_add(missing);
        Ok(())
    }

    /// One of [`State::known_leaving`].
    pub fn leaving(&mut self, name: &[u8]) -> Outcome<()> {
        let leaving = &mut self.state.leaving;
        leaving.try_reserve(1).map_err(|_| Status::DELAY)?;
        leaving.push(copied(name)?);
        Ok(())
    }

    pub fn client(&mut self, known: &KnownClient<'_>) -> Outcome<()> {
        let state = &mut self.state;
        let key = ClientKey::of(known.id).ok_or(WRONG)?;
        if state.confirmed(known.name).is_some() {
            return Err(WRONG);
        }
        let client = Client {
            key,
            name: copied(known.name)?,
            verifier: known.verifier,
            peer: known.peer,
            is_confirmed: true,
            renewed: self.now,
            busy: 0,
            sessions: with_room(SESSIONS)?,
            opens: 0,
            locks: 0,
            revoked: 0,
            has_reclaimed: known.has_reclaimed,
            may_be_listed: known.may_be_listed,
            creation: known.creation,
            created: known.created,
            used: 0,
        };
        state.names.reserve()?;
        state.clients.put(key.place, client)?;
        let hash = state.secret.hash(&known.name);
        state.names.insert(hash, key.place)?;
        state.confirmed = state.confirmed.saturating_add(1);
        state.charge(key.place, client_bytes(known.name));
        Ok(())
    }

    fn key(&self, client: u32) -> Outcome<ClientKey> {
        let client = self.state.clients.get(client);
        client.map(|client| client.key).ok_or(WRONG)
    }

    pub fn session<'a>(
        &mut self,
        known: &KnownSession,
        slots: impl Iterator<Item = KnownSlot<'a>>,
    ) -> Outcome<()> {
        let client = self.key(known.client)?;
        let count = usize::try_from(known.fore.slots).unwrap_or(usize::MAX);
        let mut own = with_room(count)?;
        let mut kept = 0_usize;
        for slot in slots {
            if own.len() == count {
                return Err(WRONG);
            }
            let slot = Slot::of(&slot)?;
            kept = kept.saturating_add(slot.bytes);
            own.push(slot);
        }
        if own.len() != count {
            return Err(WRONG);
        }
        let bytes = session_bytes(&known.fore);
        let state = &mut self.state;
        let place = known.id.first_chunk::<4>().copied().unwrap_or_default();
        let place = u32::from_be_bytes(place);
        let one = state.client_mut(client).ok_or(WRONG)?;
        one.sessions.try_reserve(1).map_err(|_| Status::DELAY)?;
        let session = Session {
            id: known.id,
            client,
            fore: known.fore,
            slots: own,
            spare_is_used: false,
            connections: with_room(CONNECTIONS)?,
            program: known.program,
            used: self.now,
            bytes,
        };
        state.sessions.put(place, session)?;
        if let Some(one) = state.client_mut(client) {
            one.sessions.push(place);
        }
        state.charge(client.place, bytes.saturating_add(kept));
        Ok(())
    }

    pub fn open(&mut self, known: KnownOpen<'_, F>) -> Outcome<()> {
        let client = self.key(known.client)?;
        let state = &mut self.state;
        let (access, deny) = allowed_by(known.kinds);
        let has = known.files.each_ref().map(Option::is_some);
        let wanted = [share::READ, share::WRITE].map(|mode| access & mode != 0);
        let owner = state.find_owner(client, known.owner, &known.handle);
        if known.place >= LOCKER || access == 0 || has != wanted || owner.is_some() {
            return Err(WRONG);
        }
        let name = copied(known.owner)?;
        state.owners.reserve()?;
        let mut open = Open::new(client, name, known.handle, known.serial);
        open.files = known.files;
        (open.access, open.deny, open.kinds) = (access, deny, known.kinds);
        open.sequence = known.sequence;
        state.opens.put(known.place, open)?;
        let hash = state.owner_hash(client, known.owner, &known.handle);
        state.owners.insert(hash, known.place)?;
        let shared = state.share(&known.handle)?;
        state.link(known.place, shared);
        if let Some(one) = state.client_mut(client) {
            one.opens = one.opens.saturating_add(1);
        }
        state.charge(client.place, open_bytes::<F>(known.owner));
        Ok(())
    }

    pub fn locker(&mut self, known: &KnownLocker<'_>) -> Outcome<()> {
        let state = &mut self.state;
        let open = state.opens.get(known.open).ok_or(WRONG)?;
        let (client, handle, file) = (open.client.ok_or(WRONG)?, open.handle, open.link.file);
        if known.place >= LOCKER || known.number > state.number {
            return Err(WRONG);
        }
        let holding = self.holding(client, &handle, known)?;
        let state = &mut self.state;
        let name = copied(known.owner)?;
        state.lockers_by_name.reserve()?;
        state.lockers_by_number.reserve()?;
        let open = state.opens.get_mut(known.open).ok_or(WRONG)?;
        let locker = Locker {
            serial: known.serial,
            client: Some(client),
            owner: name,
            number: known.number,
            holding,
            open: known.open,
            sequence: known.sequence,
            next: open.lockers,
        };
        state.lockers.put(known.place, locker)?;
        open.lockers = Some(known.place);
        let hash = state.owner_hash(client, known.owner, &handle);
        state.lockers_by_name.insert(hash, known.place)?;
        state.lockers_by_number.insert(known.number, known.place)?;
        if let Some(holding) = state.holdings.get_mut(holding) {
            holding.lockers = holding.lockers.saturating_add(1);
        }
        if let Some(shared) = state.shared.get_mut(file) {
            shared.lockers = shared.lockers.saturating_add(1);
        }
        state.count_locks(client, 0, 1);
        state.charge(client.place, locker_bytes(known.owner));
        Ok(())
    }

    /// The place of what an owner has locked of a file, by whichever opens it
    /// came. No other one has its number.
    fn holding(
        &mut self,
        client: ClientKey,
        handle: &Handle,
        known: &KnownLocker<'_>,
    ) -> Outcome<u32> {
        let state = &mut self.state;
        let same = state.lockers_by_number.find(known.number).next();
        let same = same.and_then(|place| state.lockers.get(place));
        let same = same.map(|locker| locker.holding);
        let own = state.find_lockers(client, known.owner, handle).next();
        let own = own.map(|(_, locker)| locker.holding);
        match (own, same) {
            (None, None) => {}
            (Some(own), Some(same)) if own == same => {
                let holding = state.holdings.get(own);
                let is_it = holding.is_some_and(|holding| holding.runs == known.runs);
                return is_it.then_some(own).ok_or(WRONG);
            }
            _ => return Err(WRONG),
        }
        let holding = state.holdings.insert(Holding {
            runs: known.runs,
            lockers: 0,
        })?;
        state.count_locks(client, 0, known.runs);
        state.charge(client.place, run_bytes(known.runs));
        Ok(holding)
    }

    pub fn revoked(&mut self, known: &KnownRevoked) -> Outcome<()> {
        let client = self.key(known.client)?;
        let state = &mut self.state;
        state.add_revoked(client, known.place, known.serial)
    }

    /// The server, after all that the one before knew.
    pub fn finish(self) -> Outcome<State<F>> {
        let mut state = self.state;
        state.clients.link_free();
        state.sessions.link_free();
        state.opens.link_free();
        state.lockers.link_free();
        let count = state.clients.len().saturating_add(1);
        let reserved = state.leaving.try_reserve(count);
        reserved.map_err(|_| Status::DELAY)?;
        Ok(state)
    }
}

/// What an open allows and denies for which all of this was asked.
fn allowed_by(kinds: u32) -> (u32, u32) {
    let all = (0..16_u32).filter(|&kind| kinds >> kind & 1 != 0);
    let all = all.fold(0, |all, kind| all | kind);
    (all & share::BOTH, all >> 2)
}

impl Slot {
    fn known(&self) -> KnownSlot<'_> {
        let Slot {
            sequence,
            was_used,
            request,
            kept,
            // Is false: see `owed`.
            is_busy: _,
            // Memory counts anew.
            bytes: _,
            has_spare: _,
        } = self;
        KnownSlot {
            sequence: *sequence,
            was_used: *was_used,
            request: *request,
            kept: kept.as_deref(),
        }
    }

    fn of(known: &KnownSlot<'_>) -> Outcome<Slot> {
        let kept = known.kept.map(copied).transpose()?;
        Ok(Slot {
            sequence: known.sequence,
            was_used: known.was_used,
            request: known.request,
            bytes: known.kept.map_or(0, <[u8]>::len),
            kept,
            ..Slot::default()
        })
    }
}
