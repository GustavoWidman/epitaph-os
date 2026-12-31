//! Files that clients have open. An open belongs to an owner, which stands for
//! a program at the client, and opening the same file again makes it more.

use alloc::vec::Vec;

use nfs::{
    handle::{Handle, StateId},
    ops::share,
};

use super::{
    bytes_of,
    clients::ClientKey,
    shared::{kind, Link},
    State,
};
use crate::{limits, table::copied, Outcome, Status};

/// What a file takes that is open to read and to write, besides what is known
/// of it here.
const FILE: usize = 2048;

/// Clients whose lease is over that go at once for one that wants what they
/// have. If there are more, it has to ask again.
const DROPPED: usize = 8;

/// Tells the places of owners of locks from those of opens, in the names of
/// states.
pub(super) const LOCKER: u32 = 1 << 31;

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
    pub(super) serial: u32,
    /// `None` after it is gone.
    pub(super) client: Option<ClientKey>,
    pub(super) owner: Vec<u8>,
    pub(super) handle: Handle,
    /// The file as it was opened to read, and to write. They may be the same.
    /// Each stays as long as the open allows this.
    pub(super) files: [Option<F>; 2],
    /// See [`share`].
    pub(super) access: u32,
    /// What others may not do.
    pub(super) deny: u32,
    /// A bit for each [`kind`] that an OPEN asked for. Together they make up
    /// `access` and `deny`.
    pub(super) kinds: u32,
    pub(super) link: Link,
    /// The first of the owners of locks that came by it.
    pub(super) lockers: Option<u32>,
    pub(super) sequence: u32,
    pub(super) next_gone: Option<u32>,
}

/// What there is to say of an open.
#[derive(Clone, Copy, Debug)]
pub struct AboutOpen<'a, F> {
    pub state: StateId,
    pub owner: &'a [u8],
    pub file: &'a F,
    pub access: u32,
    pub deny: u32,
}

fn bit(kind: u32) -> u32 {
    1_u32.checked_shl(kind).unwrap_or(0)
}

impl<F: Clone> Open<F> {
    /// One that allows nothing yet.
    pub(super) fn new(client: ClientKey, owner: Vec<u8>, handle: Handle, serial: u32) -> Open<F> {
        Open {
            serial,
            client: Some(client),
            owner,
            handle,
            files: [None, None],
            access: 0,
            deny: 0,
            kinds: 0,
            link: Link::default(),
            lockers: None,
            sequence: 1,
            next_gone: None,
        }
    }

    /// Allows more, for which `file` was opened.
    fn add(&mut self, access: u32, deny: u32, file: &F) {
        let modes = [share::READ, share::WRITE];
        for (place, mode) in self.files.iter_mut().zip(modes) {
            if access & mode != 0 && place.is_none() {
                *place = Some(file.clone());
            }
        }
        self.access |= access;
        self.deny |= deny;
        self.kinds |= bit(kind(access, deny));
    }

    /// Allows only this from here on, which has to be what some of the OPENs
    /// asked for together (RFC 8881, section 18.18.3). Returns the files that
    /// are of no use then.
    fn reduce(&mut self, access: u32, deny: u32) -> Outcome<[Option<F>; 2]> {
        let wanted = kind(access, deny);
        let within = (0..16).filter(|&kind| self.kinds & bit(kind) != 0 && kind & !wanted == 0);
        let (kinds, all) =
            within.fold((0, 0), |(kinds, all), kind| (kinds | bit(kind), all | kind));
        if all != wanted {
            return Err(Status::INVAL);
        }
        (self.access, self.deny, self.kinds) = (access, deny, kinds);
        let mut unused = [None, None];
        let modes = [share::READ, share::WRITE];
        for ((place, unused), mode) in self.files.iter_mut().zip(&mut unused).zip(modes) {
            if access & mode == 0 {
                *unused = place.take();
            }
        }
        Ok(unused)
    }
}

/// The number of a state after this one.
pub(super) fn next_of(sequence: u32) -> u32 {
    sequence.wrapping_add(1).max(1)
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
    pub(super) fn state_id(&self, place: u32, serial: u32, sequence: u32) -> StateId {
        let mut other = [0; 12];
        let parts = [self.instance, place, serial].map(u32::to_be_bytes);
        let bytes = parts.into_iter().flatten();
        other
            .iter_mut()
            .zip(bytes)
            .for_each(|(to, from)| *to = from);
        StateId { sequence, other }
    }

    /// Finds the place of an open, or with [`LOCKER`] that of an owner of locks,
    /// by what the client calls it.
    pub(super) fn find_state(&self, client: ClientKey, state: &StateId) -> Outcome<u32> {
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
        let known = match place & LOCKER {
            0 => (self.opens.get(place)).map(|one| (one.client, one.serial, one.sequence)),
            _ => (self.lockers.get(place & !LOCKER))
                .map(|one| (one.client, one.serial, one.sequence)),
        };
        let is_it = |&(holder, own, _): &(_, _, _)| {
            own == u32::from_be_bytes(serial) && holder == Some(client)
        };
        let Some((_, own, sequence)) = known.filter(is_it) else {
            return Err(match self.is_revoked(client, state) {
                true => Status::ADMIN_REVOKED,
                false => Status::BAD_STATEID,
            });
        };
        let known = self.state_id(place, own, sequence);
        match state.sequence {
            // The latest, whatever it is.
            0 => Ok(place),
            _ if *state == known => Ok(place),
            _ if state.is_after(&known) => Err(Status::BAD_STATEID),
            _ => Err(Status::OLD_STATEID),
        }
    }

    /// Finds an open that is one of the file with `handle`.
    pub(super) fn find_open_of(
        &self,
        client: ClientKey,
        state: &StateId,
        handle: &Handle,
    ) -> Outcome<u32> {
        let place = self.find_state(client, state)?;
        match self.opens.get(place) {
            Some(open) if open.handle == *handle => Ok(place),
            _ => Err(Status::BAD_STATEID),
        }
    }

    pub(super) fn owner_hash(&self, client: ClientKey, owner: &[u8], handle: &Handle) -> u64 {
        self.secret.hash(&(client, owner, handle))
    }

    pub(super) fn find_owner(
        &self,
        client: ClientKey,
        owner: &[u8],
        handle: &Handle,
    ) -> Option<u32> {
        let mut places = self.owners.find(self.owner_hash(client, owner, handle));
        places.find(|&place| {
            self.opens.get(place).is_some_and(|open| {
                open.client == Some(client) && open.owner == owner && open.handle == *handle
            })
        })
    }

    /// Whether nobody denies this `access` to a file, and nobody has what is to
    /// be denied, besides the open at `own`. A client whose lease is over has
    /// to go if it is in the way. It is off the list of those who may have
    /// something back before another one gets this, so that one asks again.
    fn check_share(
        &mut self,
        now: u64,
        handle: &Handle,
        access: u32,
        deny: u32,
        own: Option<u32>,
    ) -> Outcome<()> {
        for _ in 0..DROPPED {
            let against = self.find_against(handle, access, deny, own);
            let Some(open) = against.and_then(|place| self.opens.get(place)) else {
                return self.check_gone_off_list();
            };
            let holder = open.client.and_then(|key| Some((key, self.client(key)?)));
            match holder {
                Some((key, one)) if one.busy == 0 && self.has_lapsed(now, one) => {
                    self.drop_client(key);
                }
                _ => return Err(Status::SHARE_DENIED),
            }
        }
        Err(Status::DELAY)
    }

    /// Whether a client may have one more open, as far as that can be said
    /// before there is a file. One that is made only then is not made in vain.
    pub fn check_open(&mut self, now: u64, client: ClientKey, owner: &[u8]) -> Outcome<()> {
        self.check_new(client)?;
        let count = self.client(client).ok_or(Status::STALE_CLIENTID)?.opens;
        if count >= limits::OPENS {
            return Err(Status::DELAY);
        }
        let bytes = open_bytes::<F>(owner);
        self.take_or_clear(now, client.place, bytes)?;
        self.give(client.place, bytes);
        Ok(())
    }

    /// Gives a client an open of a file (OPEN), or adds to the one that the
    /// owner has. The caller has opened it already for this `access` as `file`,
    /// and keeps it until this is over, as closing it may take a while.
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
        self.check_new(client)?;
        self.open_as(now, client, owner, handle, access, deny, file)
    }

    /// The same for one that the client had before the server restarted.
    #[allow(clippy::too_many_arguments)]
    pub fn reopen(
        &mut self,
        now: u64,
        client: ClientKey,
        owner: &[u8],
        handle: &Handle,
        access: u32,
        deny: u32,
        file: F,
    ) -> Outcome<StateId> {
        self.check_reclaim(now, client)?;
        let opened = self.open_as(now, client, owner, handle, access, deny, file);
        opened.map_err(|status| match status {
            Status::SHARE_DENIED => Status::RECLAIM_CONFLICT,
            status => status,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn open_as(
        &mut self,
        now: u64,
        client: ClientKey,
        owner: &[u8],
        handle: &Handle,
        access: u32,
        deny: u32,
        file: F,
    ) -> Outcome<StateId> {
        let own = self.find_owner(client, owner, handle);
        self.check_share(now, handle, access, deny, own)?;
        if let Some(place) = own {
            let shared = self.unlink(place);
            if let Some(open) = self.opens.get_mut(place) {
                open.add(access, deny, &file);
            }
            self.link(place, shared);
            return self.next_state(place);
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
        let name = copied(owner)?;
        self.owners.reserve()?;
        self.opens.reserve()?;
        let shared = self.share(handle)?;
        let serial = self.next_serial();
        let mut open = Open::new(client, name, *handle, serial);
        open.add(access, deny, &file);
        let place = self.opens.insert(open)?;
        self.owners
            .insert(self.owner_hash(client, owner, handle), place)?;
        self.link(place, shared);
        if let Some(one) = self.client_mut(client) {
            one.opens = one.opens.saturating_add(1);
        }
        Ok(self.state_id(place, serial, 1))
    }

    /// The state of an open that has changed.
    fn next_state(&mut self, place: u32) -> Outcome<StateId> {
        let open = self.opens.get_mut(place).ok_or(Status::SERVERFAULT)?;
        open.sequence = next_of(open.sequence);
        let (serial, sequence) = (open.serial, open.sequence);
        Ok(self.state_id(place, serial, sequence))
    }

    /// Leaves an open with less than it had (OPEN_DOWNGRADE). The caller closes
    /// the files that it gets when nobody waits for this.
    pub fn downgrade(
        &mut self,
        client: ClientKey,
        state: &StateId,
        handle: &Handle,
        access: u32,
        deny: u32,
    ) -> Outcome<(StateId, [Option<F>; 2])> {
        let place = self.find_open_of(client, state, handle)?;
        let shared = self.unlink(place);
        let open = self.opens.get_mut(place).ok_or(Status::BAD_STATEID)?;
        let reduced = open.reduce(access, deny);
        self.link(place, shared);
        let unused = reduced?;
        Ok((self.next_state(place)?, unused))
    }

    /// The file of an open, for a client that does this to it. The state may be
    /// that of an owner of locks that came by it.
    pub fn file(
        &self,
        client: ClientKey,
        state: &StateId,
        handle: &Handle,
        access: u32,
    ) -> Outcome<F> {
        let place = self.find_state(client, state)?;
        let place = match place & LOCKER {
            0 => place,
            _ => {
                let locker = self.lockers.get(place & !LOCKER);
                locker.ok_or(Status::BAD_STATEID)?.open
            }
        };
        let open = self.opens.get(place).ok_or(Status::BAD_STATEID)?;
        if open.handle != *handle {
            return Err(Status::BAD_STATEID);
        }
        if open.access & access != access {
            return Err(Status::OPENMODE);
        }
        let [to_read, to_write] = &open.files;
        let file = match access & share::WRITE {
            0 => to_read.as_ref().or(to_write.as_ref()),
            _ => to_write.as_ref(),
        };
        file.cloned().ok_or(Status::SERVERFAULT)
    }

    /// Whether somebody without an open may do this to a file.
    pub fn check_unopened(&mut self, now: u64, handle: &Handle, access: u32) -> Outcome<()> {
        self.check_grace()?;
        let checked = self.check_share(now, handle, access & share::BOTH, 0, None);
        checked.map_err(|status| match status {
            Status::SHARE_DENIED => Status::LOCKED,
            status => status,
        })
    }

    /// Ends an open (CLOSE), and with it the locks of those that came by it.
    pub fn close(&mut self, client: ClientKey, state: &StateId, handle: &Handle) -> Outcome<()> {
        let place = self.find_open_of(client, state, handle)?;
        self.drop_open(place);
        Ok(())
    }

    /// Ends an open. Its place stays taken until the caller has the file and has
    /// let go of the locks.
    pub(super) fn drop_open(&mut self, place: u32) {
        let mut lockers = self.opens.get(place).and_then(|open| open.lockers);
        while let Some(locker) = lockers {
            lockers = self.forget_locker(locker);
        }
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
        let shared = self.unlink(place);
        self.unshare(shared);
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
        self.find_state(client, state).err().unwrap_or(Status::OK)
    }

    /// A client knows that a state is gone (FREE_STATEID). One of an open goes
    /// with a CLOSE.
    pub fn free(&mut self, client: ClientKey, state: &StateId) -> Outcome<()> {
        if self.free_revoked(client, state) {
            return Ok(());
        }
        let place = self.find_state(client, state)?;
        match place & LOCKER {
            0 => Err(Status::LOCKS_HELD),
            _ => self.leave_locker(place & !LOCKER),
        }
    }

    /// The opens of a client.
    pub fn opens(&self, client: ClientKey) -> impl Iterator<Item = AboutOpen<'_, F>> {
        let opens = self.opens.iter();
        let own = opens.filter(move |(_, open)| open.client == Some(client));
        own.filter_map(|(place, open)| {
            Some(AboutOpen {
                state: self.state_id(place, open.serial, open.sequence),
                owner: &open.owner,
                file: open.files.iter().flatten().next()?,
                access: open.access,
                deny: open.deny,
            })
        })
    }
}

pub(super) fn open_bytes<F>(owner: &[u8]) -> usize {
    bytes_of::<Open<F>>(1)
        .saturating_add(owner.len())
        .saturating_add(FILE)
}
