//! Who the clients are. One introduces itself with a name that stays the same
//! when it restarts and a verifier that does not, and is confirmed by its first
//! session (RFC 8881, sections 18.35 and 18.36).

use alloc::vec::Vec;

use nfs::ops::{exchange, Verifier};

use super::{bytes_of, sessions::OpenedSession, with_room, State};
use crate::{
    address::{pick, Address, Candidate},
    limits,
    request::{Introduction, Protection},
    Outcome, Status,
};

/// The user and the group in whose name a call was made. `None` for nobody.
pub type Who = Option<(u32, u32)>;

/// Where a call comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    pub address: Address,
    pub who: Who,
}

/// A client, and only that one: another one in its place has another number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientKey {
    pub(super) place: u32,
    random: u32,
}

impl ClientKey {
    /// The number that the client knows itself by.
    pub fn id(&self) -> u64 {
        u64::from(self.random) << 32 | u64::from(self.place)
    }

    pub(super) fn of(id: u64) -> Option<ClientKey> {
        Some(ClientKey {
            place: u32::try_from(id & 0xffff_ffff).ok()?,
            random: u32::try_from(id >> 32).ok()?,
        })
    }
}

/// Clients that [`State::expire`] forgets at once.
pub const EXPIRED: usize = 64;

#[derive(Debug)]
pub(super) struct Client {
    pub(super) key: ClientKey,
    pub(super) name: Vec<u8>,
    pub(super) verifier: Verifier,
    pub(super) peer: Peer,
    pub(super) is_confirmed: bool,
    /// When it was heard last.
    pub(super) renewed: u64,
    /// Its requests that are being carried out.
    pub(super) busy: u32,
    /// Places of its sessions.
    pub(super) sessions: Vec<u32>,
    pub(super) opens: u32,
    /// Its owners of locks and the runs of bytes that they have, together.
    pub(super) locks: u32,
    /// What was taken from it that it has not said it knows of.
    pub(super) revoked: u32,
    /// It has said that it takes nothing back from before a restart, and is on the
    /// list of those who may after the next one.
    pub(super) has_reclaimed: bool,
    /// It is on that, or somebody has begun to write it there.
    pub(super) may_be_listed: bool,
    /// The number of the last request for a session, and its answer.
    pub(super) creation: u32,
    pub(super) created: Option<Outcome<OpenedSession>>,
    /// Bytes that count for it.
    pub(super) used: usize,
}

/// What a client is told after it introduced itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewClient {
    pub id: u64,
    /// For its next session.
    pub sequence: u32,
    /// See [`exchange`].
    pub flags: u32,
}

/// What there is to say of a client.
#[derive(Clone, Copy, Debug)]
pub struct About<'a> {
    pub key: ClientKey,
    pub name: &'a [u8],
    pub address: Address,
    pub is_confirmed: bool,
    /// Nanoseconds since it was heard.
    pub silent: u64,
    /// Its lease is over.
    pub has_lapsed: bool,
    pub opens: u32,
}

impl Client {
    fn describe(&self) -> NewClient {
        let confirmed = if self.is_confirmed {
            exchange::CONFIRMED
        } else {
            0
        };
        NewClient {
            id: self.key.id(),
            sequence: self.creation.wrapping_add(1),
            flags: exchange::NO_PNFS | confirmed,
        }
    }

    fn has_state(&self) -> bool {
        !self.sessions.is_empty() || self.opens > 0
    }
}

impl<F: Clone> State<F> {
    pub(super) fn client(&self, key: ClientKey) -> Option<&Client> {
        self.clients
            .get(key.place)
            .filter(|client| client.key == key)
    }

    pub(super) fn client_mut(&mut self, key: ClientKey) -> Option<&mut Client> {
        self.clients
            .get_mut(key.place)
            .filter(|client| client.key == key)
    }

    /// The client that knows itself by this number.
    pub(super) fn client_with(&self, id: u64) -> Outcome<ClientKey> {
        let key = ClientKey::of(id).filter(|&key| self.client(key).is_some());
        key.ok_or(Status::STALE_CLIENTID)
    }

    pub(super) fn has_lapsed(&self, now: u64, client: &Client) -> bool {
        now.saturating_sub(client.renewed) > self.limits.lease
    }

    /// The client with this name of which this is true.
    fn named(&self, name: &[u8], is_it: impl Fn(&Client) -> bool) -> Option<&Client> {
        let is_it = |client: &Client| client.name == name && is_it(client);
        let mut places = self.names.find(self.secret.hash(&name));
        let place = places.find(|&place| self.clients.get(place).is_some_and(&is_it))?;
        self.clients.get(place)
    }

    pub(super) fn confirmed(&self, name: &[u8]) -> Option<&Client> {
        self.named(name, |client| client.is_confirmed)
    }

    /// A client says who it is (EXCHANGE_ID). `random` makes the number that it
    /// gets one that nobody guesses.
    pub fn introduce(
        &mut self,
        now: u64,
        peer: &Peer,
        introduction: &Introduction<'_>,
        random: u32,
    ) -> Outcome<NewClient> {
        if introduction.flags & !exchange::ASKED != 0 {
            return Err(Status::INVAL);
        }
        match introduction.protection {
            Protection::None => {}
            // A credential that anybody can write protects nothing.
            Protection::Machine => return Err(Status::INVAL),
            Protection::Secret => return Err(Status::ENCR_ALG_UNSUPP),
        }
        let name = introduction.name.to_vec().map_err(|_| Status::DELAY)?;
        let updates = introduction.flags & exchange::UPDATES != 0;
        let Some(known) = self.confirmed(&name) else {
            return match updates {
                true => Err(Status::NOENT),
                false => self.add(now, peer, name, introduction.verifier, random),
            };
        };
        let is_same = known.verifier == introduction.verifier;
        match (updates, known.peer.who == peer.who) {
            (true, false) => return Err(Status::PERM),
            (true, true) if !is_same => return Err(Status::NOT_SAME),
            (_, true) if is_same => return Ok(known.describe()),
            // It restarted. What it had stays until it has a session.
            (_, true) => {}
            (false, false) => self.check_name(now, &name, peer)?,
        }
        self.add(now, peer, name, introduction.verifier, random)
    }

    /// Whether `peer` may have this name. Somebody else who has it and uses it
    /// keeps it.
    fn check_name(&self, now: u64, name: &[u8], peer: &Peer) -> Outcome<()> {
        let is_taken = self.confirmed(name).is_some_and(|known| {
            known.peer.who != peer.who && known.has_state() && !self.has_lapsed(now, known)
        });
        match is_taken {
            true => Err(Status::CLID_INUSE),
            false => Ok(()),
        }
    }

    /// Adds a client that has no session yet, in the place of what the same one
    /// said before.
    fn add(
        &mut self,
        now: u64,
        peer: &Peer,
        name: Vec<u8>,
        verifier: Verifier,
        random: u32,
    ) -> Outcome<NewClient> {
        let before = self.named(&name, |one| !one.is_confirmed && one.peer == *peer);
        if let Some(before) = before.map(|client| client.key) {
            self.drop_client(before);
        }
        self.make_room_for_stranger(peer)?;
        let gone = self.clients.len().saturating_add(1);
        (self.leaving.try_reserve(gone)).map_err(|_| Status::DELAY)?;
        let hash = self.secret.hash(&name.as_slice());
        self.names.reserve()?;
        let bytes = client_bytes(&name);
        let client = Client {
            key: ClientKey { place: 0, random },
            name,
            verifier,
            peer: *peer,
            is_confirmed: false,
            renewed: now,
            busy: 0,
            sessions: with_room(limits::SESSIONS)?,
            opens: 0,
            locks: 0,
            revoked: 0,
            has_reclaimed: false,
            may_be_listed: false,
            creation: random,
            created: None,
            used: 0,
        };
        let place = self.clients.insert(client)?;
        self.names.insert(hash, place)?;
        if let Err(status) = self.take_or_clear(now, place, bytes) {
            self.names.remove(hash, place);
            self.clients.remove(place);
            return Err(status);
        }
        let client = self.clients.get_mut(place).ok_or(Status::SERVERFAULT)?;
        client.key.place = place;
        Ok(client.describe())
    }

    /// Has one of the clients without a session go if there are too many, first
    /// of all one from the same place.
    fn make_room_for_stranger(&mut self, peer: &Peer) -> Outcome<()> {
        let total = self.clients.len().saturating_sub(self.confirmed);
        if total < limits::UNCONFIRMED_BESIDE {
            return Ok(());
        }
        let place = peer.address.place();
        let mut strangers = with_room(total)?;
        let unconfirmed = self.clients.iter().filter(|(_, one)| !one.is_confirmed);
        strangers.extend(unconfirmed.map(|(id, one)| Candidate {
            place: one.peer.address.place(),
            since: one.renewed,
            id,
        }));
        let beside = strangers.iter().filter(|one| one.place == place).count();
        if beside >= limits::UNCONFIRMED_BESIDE {
            strangers.retain(|one| one.place == place);
        } else if total < limits::UNCONFIRMED {
            return Ok(());
        }
        let gone = pick(&mut strangers).and_then(|id| self.clients.get(id));
        let gone = gone.ok_or(Status::DELAY)?.key;
        self.drop_client(gone);
        Ok(())
    }

    /// Makes a client one that has a session, in the place of the one that it
    /// was before it restarted.
    pub(super) fn confirm(&mut self, now: u64, key: ClientKey) -> Outcome<()> {
        let client = self.client(key).ok_or(Status::STALE_CLIENTID)?;
        if client.is_confirmed {
            return Ok(());
        }
        let peer = client.peer;
        let mut may_be_listed = client.may_be_listed;
        let before = self
            .confirmed(&client.name)
            .map(|known| (known.key, known.busy));
        self.check_name(now, &client.name, &peer)?;
        match before {
            // A write of it may still be under way.
            Some((_, 1..)) => return Err(Status::DELAY),
            // The name stays on the list, as this is the same client, and goes
            // when this one does.
            Some((before, 0)) => {
                let before = self.remove_client(before);
                may_be_listed |= before.is_some_and(|before| before.may_be_listed);
            }
            None => {
                while self.confirmed >= self.limits.clients {
                    self.drop_one_for_another(now, key.place)?;
                }
            }
        }
        let client = self.client_mut(key).ok_or(Status::STALE_CLIENTID)?;
        client.is_confirmed = true;
        client.may_be_listed = may_be_listed;
        self.confirmed = self.confirmed.saturating_add(1);
        Ok(())
    }

    /// Has a client go, so that the one at `except` can have a session.
    fn drop_one_for_another(&mut self, now: u64, except: u32) -> Outcome<()> {
        if self.drop_lapsed(now, except) {
            return Ok(());
        }
        // One that has nothing open loses nothing: it makes a new session.
        let mut idle = with_room(self.confirmed)?;
        let clients = self.clients.iter().filter(|(_, one)| one.is_confirmed);
        let clients = clients.filter(|(_, one)| one.opens == 0 && one.busy == 0);
        idle.extend(clients.map(|(id, one)| Candidate {
            place: one.peer.address.place(),
            since: one.renewed,
            id,
        }));
        let gone = pick(&mut idle).and_then(|id| self.clients.get(id));
        let gone = gone.ok_or(Status::DELAY)?.key;
        self.drop_client(gone);
        Ok(())
    }

    /// Has the client go whose lease ended first, but not the one at `except`.
    /// Returns whether there was one.
    pub(super) fn drop_lapsed(&mut self, now: u64, except: u32) -> bool {
        let clients = self.clients.iter();
        let lapsed = clients.filter(|&(place, client)| {
            place != except && client.busy == 0 && self.has_lapsed(now, client)
        });
        let first = lapsed.min_by_key(|(_, client)| client.renewed);
        match first.map(|(_, client)| client.key) {
            Some(key) => {
                self.drop_client(key);
                true
            }
            None => false,
        }
    }

    /// Forgets a client and all that it has. It must not have any of that back
    /// after a restart, as others may have it then.
    pub fn drop_client(&mut self, key: ClientKey) {
        let gone = self.remove_client(key);
        if let Some(client) = gone.filter(|client| client.may_be_listed) {
            self.leaving.push(client.name);
        }
    }

    fn remove_client(&mut self, key: ClientKey) -> Option<Client> {
        let client = self.client(key)?;
        let hash = self.secret.hash(&client.name.as_slice());
        if client.is_confirmed {
            self.confirmed = self.confirmed.saturating_sub(1);
        }
        self.drop_sessions_of(key);
        self.drop_opens_of(key);
        self.forget_revoked_of(key);
        self.names.remove(hash, key.place);
        let client = self.clients.remove(key.place)?;
        self.used = self.used.saturating_sub(client.used);
        Some(client)
    }

    /// A client that is about to go says so (DESTROY_CLIENTID).
    pub fn leave(&mut self, id: u64) -> Outcome<()> {
        let key = self.client_with(id)?;
        let client = self.client(key).ok_or(Status::STALE_CLIENTID)?;
        if client.has_state() || client.busy > 0 {
            return Err(Status::CLIENTID_BUSY);
        }
        self.drop_client(key);
        Ok(())
    }

    /// Forgets clients that have been silent for a lease and have nothing open.
    /// Those that do keep it until somebody wants it. Returns whether there may
    /// be more: only [`EXPIRED`] go at once, so that others get at the state in
    /// between.
    pub fn expire(&mut self, now: u64) -> bool {
        self.look_at_grace(now);
        let mut from = 0;
        for _ in 0..EXPIRED {
            let gone = self.clients.iter_from(from).find(|(_, client)| {
                client.opens == 0 && client.busy == 0 && self.has_lapsed(now, client)
            });
            let Some(key) = gone.map(|(_, client)| client.key) else {
                return false;
            };
            self.drop_client(key);
            from = key.place;
        }
        true
    }

    pub fn clients(&self, now: u64) -> impl Iterator<Item = About<'_>> {
        self.clients.iter().map(move |(_, client)| About {
            key: client.key,
            name: &client.name,
            address: client.peer.address,
            is_confirmed: client.is_confirmed,
            silent: now.saturating_sub(client.renewed),
            has_lapsed: self.has_lapsed(now, client),
            opens: client.opens,
        })
    }
}

/// What a client takes without anything that it has.
pub(super) fn client_bytes(name: &[u8]) -> usize {
    bytes_of::<Client>(1)
        .saturating_add(bytes_of::<u32>(limits::SESSIONS))
        .saturating_add(name.len())
}
