//! Files that clients have open. An open belongs to an owner, which stands for
//! a program at the client, and opening the same file again makes it more.

use alloc::vec::Vec;

use nfs::{
    handle::{Handle, StateId},
    ops::share,
};

use super::{bytes_of, clients::ClientKey, State};
use crate::{limits, table::copied, Outcome, Status};

/// What a file takes that is open, besides what is known of it here.
const FILE: usize = 1024;

/// After a CLOSE there is no state, and nothing may use this one.
pub const CLOSED: StateId = StateId {
    sequence: u32::MAX,
    other: [0; 12],
};

/// For a read that looks at no locks.
const BYPASS: StateId = StateId {
    sequence: u32::MAX,
    other: [0xff; 12],
};

#[derive(Debug)]
pub(super) struct Open<F> {
    serial: u32,
    /// `None` after it is gone.
    client: Option<ClientKey>,
    owner: Vec<u8>,
    handle: Handle,
    pub(super) file: F,
    /// See [`share`].
    access: u32,
    /// What others may not do.
    deny: u32,
    sequence: u32,
    pub(super) next_gone: Option<u32>,
}

/// What there is to say of an open.
#[derive(Clone, Copy, Debug)]
pub struct AboutOpen<'a> {
    pub state: StateId,
    pub owner: &'a [u8],
    pub handle: &'a Handle,
    pub access: u32,
    pub deny: u32,
}

/// Whether a state stands for none.
pub fn is_special(state: &StateId) -> bool {
    matches!(*state, StateId::ANONYMOUS | BYPASS)
}

/// Whether a state is one of those that every server knows.
fn is_uniform(other: &[u8; 12]) -> bool {
    matches!(*other, [0, ..] | [0xff, ..])
        && other.windows(2).all(|pair| pair.first() == pair.last())
}

impl<F: Clone> State<F> {
    fn state_id(&self, place: u32, serial: u32, sequence: u32) -> StateId {
        let mut other = [0; 12];
        let parts = [self.instance, place, serial].map(u32::to_be_bytes);
        let bytes = parts.into_iter().flatten();
        other
            .iter_mut()
            .zip(bytes)
            .for_each(|(to, from)| *to = from);
        StateId { sequence, other }
    }

    /// Finds an open of a client by what it calls it.
    fn find_open(&self, client: ClientKey, state: &StateId) -> Outcome<u32> {
        let (words, _) = state.other.as_chunks::<4>();
        let &[instance, place, serial] = words else {
            return Err(Status::BAD_STATEID);
        };
        if u32::from_be_bytes(instance) != self.instance {
            return Err(match is_uniform(&state.other) {
                true => Status::BAD_STATEID,
                false => Status::STALE_STATEID,
            });
        }
        let place = u32::from_be_bytes(place);
        let open = self.opens.get(place).ok_or(Status::BAD_STATEID)?;
        if open.serial != u32::from_be_bytes(serial) || open.client != Some(client) {
            return Err(Status::BAD_STATEID);
        }
        let known = self.state_id(place, open.serial, open.sequence);
        match state.sequence {
            // The latest, whatever it is.
            0 => Ok(place),
            _ if *state == known => Ok(place),
            _ if state.is_after(&known) => Err(Status::BAD_STATEID),
            _ => Err(Status::OLD_STATEID),
        }
    }

    fn opens_of_file<'a>(&'a self, handle: &'a Handle) -> impl Iterator<Item = &'a Open<F>> {
        let places = self.files.find(self.secret.hash(handle));
        places
            .filter_map(|place| self.opens.get(place))
            .filter(move |open| open.handle == *handle)
    }

    fn owner_hash(&self, client: ClientKey, owner: &[u8], handle: &Handle) -> u64 {
        self.secret.hash(&(client, owner, handle))
    }

    fn find_owner(&self, client: ClientKey, owner: &[u8], handle: &Handle) -> Option<u32> {
        let mut places = self.owners.find(self.owner_hash(client, owner, handle));
        places.find(|&place| {
            self.opens.get(place).is_some_and(|open| {
                open.client == Some(client) && open.owner == owner && open.handle == *handle
            })
        })
    }

    /// Whether nobody denies this `access` to a file, and nobody has what is to
    /// be denied, besides the open at `except`. A client whose lease is over
    /// has to go if it is in the way.
    fn check_share(
        &mut self,
        now: u64,
        handle: &Handle,
        access: u32,
        deny: u32,
        except: Option<(ClientKey, &[u8])>,
    ) -> Outcome<()> {
        loop {
            let conflict = self.opens_of_file(handle).find(|open| {
                let is_own = except.is_some_and(|(client, owner)| {
                    open.client == Some(client) && open.owner == owner
                });
                !is_own && (open.deny & access != 0 || open.access & deny != 0)
            });
            let Some(open) = conflict else {
                return Ok(());
            };
            let holder = open.client.and_then(|key| Some((key, self.client(key)?)));
            match holder {
                Some((key, one)) if one.busy == 0 && self.has_lapsed(now, one) => {
                    self.drop_client(key);
                }
                _ => return Err(Status::SHARE_DENIED),
            }
        }
    }

    /// Gives a client an open of a file (OPEN), or adds to the one that the
    /// owner has. The caller has opened it already as `file`, and
    /// keeps it until this is over, as closing it may take a while.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        &mut self,
        now: u64,
        client: ClientKey,
        owner: &[u8],
        handle: &Handle,
        access: u32,
        deny: u32,
        file: F,
    ) -> Outcome<StateId> {
        self.check_reclaimed(client)?;
        self.check_share(now, handle, access, deny, Some((client, owner)))?;
        if let Some(place) = self.find_owner(client, owner, handle) {
            let open = self.opens.get_mut(place).ok_or(Status::SERVERFAULT)?;
            open.access |= access;
            open.deny |= deny;
            open.sequence = open.sequence.wrapping_add(1).max(1);
            let (serial, sequence) = (open.serial, open.sequence);
            return Ok(self.state_id(place, serial, sequence));
        }
        let count = self.client(client).ok_or(Status::STALE_CLIENTID)?.opens;
        if count >= limits::OPENS {
            return Err(Status::DELAY);
        }
        let bytes = open_bytes::<F>(owner);
        self.take_or_clear(now, client.place, bytes)?;
        let added = self.add_open(client, owner, handle, access, deny, file);
        if added.is_err() {
            self.give(client.place, bytes);
        }
        added
    }

    fn add_open(
        &mut self,
        client: ClientKey,
        owner: &[u8],
        handle: &Handle,
        access: u32,
        deny: u32,
        file: F,
    ) -> Outcome<StateId> {
        self.owners.reserve()?;
        self.files.reserve()?;
        let serial = self.next_serial();
        let place = self.opens.insert(Open {
            serial,
            client: Some(client),
            owner: copied(owner)?,
            handle: *handle,
            file,
            access,
            deny,
            sequence: 1,
            next_gone: None,
        })?;
        self.owners
            .insert(self.owner_hash(client, owner, handle), place)?;
        self.files.insert(self.secret.hash(handle), place)?;
        if let Some(one) = self.client_mut(client) {
            one.opens = one.opens.saturating_add(1);
        }
        Ok(self.state_id(place, serial, 1))
    }

    /// The file of an open, for a client that does this to it.
    pub fn file(
        &self,
        client: ClientKey,
        state: &StateId,
        handle: &Handle,
        access: u32,
    ) -> Outcome<F> {
        let place = self.find_open(client, state)?;
        let open = self.opens.get(place).ok_or(Status::BAD_STATEID)?;
        if open.handle != *handle {
            return Err(Status::BAD_STATEID);
        }
        match open.access & access == access {
            true => Ok(open.file.clone()),
            false => Err(Status::OPENMODE),
        }
    }

    /// Whether somebody without an open may do this to a file.
    pub fn check_unopened(&mut self, now: u64, handle: &Handle, access: u32) -> Outcome<()> {
        let checked = self.check_share(now, handle, access & share::BOTH, 0, None);
        checked.map_err(|_| Status::LOCKED)
    }

    /// Ends an open (CLOSE).
    pub fn close(&mut self, client: ClientKey, state: &StateId, handle: &Handle) -> Outcome<()> {
        let place = self.find_open(client, state)?;
        let open = self.opens.get(place).ok_or(Status::BAD_STATEID)?;
        if open.handle != *handle {
            return Err(Status::BAD_STATEID);
        }
        self.drop_open(place);
        Ok(())
    }

    /// Ends an open. Its place stays taken until the caller has the file.
    fn drop_open(&mut self, place: u32) {
        let gone = self.gone;
        let Some(open) = self.opens.get_mut(place) else {
            return;
        };
        let Some(client) = open.client.take() else {
            return;
        };
        open.next_gone = gone;
        self.gone = Some(place);
        let (owner, handle) = (core::mem::take(&mut open.owner), open.handle);
        let hash = self.owner_hash(client, &owner, &handle);
        self.owners.remove(hash, place);
        self.files.remove(self.secret.hash(&handle), place);
        if let Some(one) = self.client_mut(client) {
            one.opens = one.opens.saturating_sub(1);
        }
        self.give(client.place, open_bytes::<F>(&owner));
    }

    pub(super) fn drop_opens_of(&mut self, client: ClientKey) {
        let mut from = 0;
        while self.client(client).is_some_and(|one| one.opens > 0) {
            let own = self
                .opens
                .iter_from(from)
                .find(|(_, open)| open.client == Some(client));
            let Some(place) = own.map(|(place, _)| place) else {
                return;
            };
            self.drop_open(place);
            from = place;
        }
    }

    /// Whether a client has this state (TEST_STATEID).
    pub fn test(&self, client: ClientKey, state: &StateId) -> Status {
        self.find_open(client, state).err().unwrap_or(Status::OK)
    }

    /// A client knows that a state is gone (FREE_STATEID). One of an open goes
    /// with a CLOSE.
    pub fn free(&self, client: ClientKey, state: &StateId) -> Outcome<()> {
        self.find_open(client, state)?;
        Err(Status::LOCKS_HELD)
    }

    /// The opens of a client.
    pub fn opens(&self, client: ClientKey) -> impl Iterator<Item = AboutOpen<'_>> {
        let opens = self.opens.iter();
        let own = opens.filter(move |(_, open)| open.client == Some(client));
        own.map(|(place, open)| AboutOpen {
            state: self.state_id(place, open.serial, open.sequence),
            owner: &open.owner,
            handle: &open.handle,
            access: open.access,
            deny: open.deny,
        })
    }
}

fn open_bytes<F>(owner: &[u8]) -> usize {
    bytes_of::<Open<F>>(1)
        .saturating_add(owner.len())
        .saturating_add(FILE)
}
