//! Who has locks on bytes of files. Which bytes these are is known where the
//! locks of programs are, as both see each other.
//!
//! An owner of locks stands for a program at the client. For its first lock on a
//! file it shows an open, and gets a state for all of its locks there, which
//! goes with that open. A number stands for such an owner where the bytes are
//! known. It is never used again, so that nothing that is let go late is one of
//! another's.

use alloc::vec::Vec;

use nfs::{
    handle::{Handle, StateId},
    locks::Span,
    ops::share,
};

use super::{
    bytes_of,
    clients::ClientKey,
    opens::{next_of, LOCKER},
    State,
};
use crate::{limits, table::copied, Outcome, Status};

/// What a run of locked bytes takes where it is kept.
const RUN: usize = 96;

/// One more lock is one more run, and cuts one in two at most.
const RUNS: u32 = 2;

/// An owner of locks on a file.
#[derive(Debug)]
pub(super) struct Locker {
    pub(super) serial: u32,
    /// `None` after it is gone.
    pub(super) client: Option<ClientKey>,
    pub(super) owner: Vec<u8>,
    /// Stands for it where the bytes are known. One that has come by several
    /// opens of a file has the same one in each.
    pub(super) number: u64,
    /// The place of what it has locked.
    pub(super) holding: u32,
    /// The place of the open that it came by.
    pub(super) open: u32,
    pub(super) sequence: u32,
    /// The next one that came by the same open.
    pub(super) next: Option<u32>,
}

/// What an owner has locked of a file, by whichever opens it came.
#[derive(Debug)]
pub(super) struct Holding {
    /// How many runs of bytes.
    pub(super) runs: u32,
    /// How many states the owner has for them.
    pub(super) lockers: u32,
}

/// Who asks for a lock.
#[derive(Clone, Copy, Debug)]
pub enum Asker<'a> {
    /// One who shows an open, as it has no lock on the file yet.
    New { open: StateId, owner: &'a [u8] },
    /// One who has some.
    Known(StateId),
}

/// A lock that is in the way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    pub span: Span,
    /// The number of its owner. `None` for a program here.
    pub owner: Option<u64>,
}

/// A lock that is in the way, as the client hears of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    pub span: Span,
    /// 0 for a program here, which has no name either.
    pub client: u64,
    pub owner: Vec<u8>,
}

/// What stops a client from having a lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Blocked {
    By(Holder),
    /// Somebody who is gone. The caller does what [`State::take_gone`] says, and
    /// asks again.
    Going,
    Failed(Status),
}

impl From<Status> for Blocked {
    fn from(status: Status) -> Blocked {
        Blocked::Failed(status)
    }
}

/// What there is to say of an owner of locks.
#[derive(Clone, Copy, Debug)]
pub struct AboutLocker<'a, F> {
    pub state: StateId,
    pub owner: &'a [u8],
    pub file: &'a F,
    pub number: u64,
}

pub(super) fn locker_bytes(owner: &[u8]) -> usize {
    let own = bytes_of::<Locker>(1).saturating_add(bytes_of::<Holding>(1));
    own.saturating_add(owner.len())
}

pub(super) fn run_bytes(runs: u32) -> usize {
    usize::try_from(runs).unwrap_or(0).saturating_mul(RUN)
}

impl<F: Clone> State<F> {
    /// The owners of locks with this name on a file. There can be one for each
    /// of the client's opens.
    pub(super) fn find_lockers<'a>(
        &'a self,
        client: ClientKey,
        owner: &'a [u8],
        handle: &'a Handle,
    ) -> impl Iterator<Item = (u32, &'a Locker)> {
        let places = self
            .lockers_by_name
            .find(self.owner_hash(client, owner, handle));
        places.filter_map(move |place| {
            let locker = self.lockers.get(place)?;
            let is_it = locker.client == Some(client)
                && locker.owner == owner
                && self.opens.get(locker.open)?.handle == *handle;
            is_it.then_some((place, locker))
        })
    }

    /// Gives a client a lock (LOCK). `lock` takes it for the owner with the
    /// number that it gets, and says how many runs of bytes this one has then,
    /// or what is in the way. It must not wait for long. The client may have had
    /// it before the server restarted.
    #[allow(clippy::too_many_arguments)]
    pub fn lock(
        &mut self,
        now: u64,
        client: ClientKey,
        asker: &Asker<'_>,
        handle: &Handle,
        span: &Span,
        is_reclaim: bool,
        lock: impl FnOnce(&F, u64) -> Outcome<Result<u32, Held>>,
    ) -> Result<StateId, Blocked> {
        match is_reclaim {
            true => self.check_reclaim(now, client)?,
            false => self.check_new(client)?,
        }
        if !self.are_gone_off_list() {
            return Err(Blocked::Going);
        }
        let (place, is_new) = match *asker {
            Asker::Known(state) => (self.find_locker(client, &state, handle)?, false),
            Asker::New { open, owner } => self.make_locker(now, client, &open, owner, handle)?,
        };
        let taken = self.lock_as(now, client, place, span, lock);
        if taken.is_err() && is_new {
            self.free_locker(place);
        }
        match taken {
            Err(Blocked::By(_)) if is_reclaim => Err(Status::RECLAIM_CONFLICT.into()),
            taken => taken,
        }
    }

    fn lock_as(
        &mut self,
        now: u64,
        client: ClientKey,
        place: u32,
        span: &Span,
        lock: impl FnOnce(&F, u64) -> Outcome<Result<u32, Held>>,
    ) -> Result<StateId, Blocked> {
        let locker = self.lockers.get(place).ok_or(Status::SERVERFAULT)?;
        let number = locker.number;
        let access = match span.is_write {
            true => share::WRITE,
            false => share::READ,
        };
        let open = self.opens.get(locker.open).ok_or(Status::SERVERFAULT)?;
        if open.access & access == 0 {
            return Err(Status::OPENMODE.into());
        }
        let file = open.files.iter().flatten().next().cloned();
        let file = file.ok_or(Status::SERVERFAULT)?;
        let known = self.client(client).ok_or(Status::STALE_CLIENTID)?;
        if known.locks.saturating_add(RUNS) > limits::LOCKS {
            return Err(Status::DELAY.into());
        }
        let bytes = run_bytes(RUNS);
        self.take_or_clear(now, client.place, bytes)?;
        self.give(client.place, bytes);
        match lock(&file, number)? {
            Ok(runs) => Ok(self.locked(place, runs)?),
            Err(held) => Err(self.blocked_by(now, &held)),
        }
    }

    /// An owner has this many runs of bytes. Returns its next state.
    fn locked(&mut self, place: u32, runs: u32) -> Outcome<StateId> {
        let locker = self.lockers.get_mut(place).ok_or(Status::SERVERFAULT)?;
        let holding = self.holdings.get_mut(locker.holding);
        let holding = holding.ok_or(Status::SERVERFAULT)?;
        let before = core::mem::replace(&mut holding.runs, runs);
        locker.sequence = next_of(locker.sequence);
        let (client, serial, sequence) = (locker.client, locker.serial, locker.sequence);
        if let Some(client) = client {
            self.count_locks(client, before, runs);
            self.give(client.place, run_bytes(before));
            self.charge(client.place, run_bytes(runs));
        }
        Ok(self.state_id(place | LOCKER, serial, sequence))
    }

    pub(super) fn count_locks(&mut self, client: ClientKey, less: u32, more: u32) {
        if let Some(one) = self.client_mut(client) {
            one.locks = one.locks.saturating_sub(less).saturating_add(more);
        }
    }

    /// Finds out whose lock is in the way.
    fn blocked_by(&mut self, now: u64, held: &Held) -> Blocked {
        let Some(number) = held.owner else {
            return Blocked::By(Holder {
                span: held.span,
                client: 0,
                owner: Vec::new(),
            });
        };
        if self.makes_way(now, number) {
            return Blocked::Going;
        }
        let place = self.lockers_by_number.find(number).next();
        let locker = place.and_then(|place| self.lockers.get(place));
        let Some((locker, key)) = locker.and_then(|one| Some((one, one.client?))) else {
            return Blocked::Going;
        };
        match copied(&locker.owner) {
            Ok(owner) => Blocked::By(Holder {
                span: held.span,
                client: key.id(),
                owner,
            }),
            Err(status) => status.into(),
        }
    }

    /// Has the client go that the owner with this number is at, if its lease is
    /// over: somebody else wants what is locked. If it does, the caller does what
    /// [`State::take_gone`] says.
    pub fn makes_way(&mut self, now: u64, number: u64) -> bool {
        let place = self.lockers_by_number.find(number).next();
        let key = place.and_then(|place| self.lockers.get(place)?.client);
        let Some(key) = key else {
            return false;
        };
        let goes = self
            .client(key)
            .is_some_and(|one| one.busy == 0 && self.has_lapsed(now, one));
        if goes {
            self.drop_client(key);
        }
        goes
    }

    /// Finds the owner that shows an open, or makes it. Says whether it did.
    fn make_locker(
        &mut self,
        now: u64,
        client: ClientKey,
        open: &StateId,
        owner: &[u8],
        handle: &Handle,
    ) -> Outcome<(u32, bool)> {
        let open = self.find_open_of(client, open, handle)?;
        let same = |(place, one): (u32, &Locker)| (one.open == open).then_some(place);
        if let Some(place) = self.find_lockers(client, owner, handle).find_map(same) {
            return Ok((place, false));
        }
        let file = self.opens.get(open).map(|open| open.link.file);
        let file = file.ok_or(Status::SERVERFAULT)?;
        let beside = self.shared.get(file).map_or(0, |shared| shared.lockers);
        let count = self.client(client).ok_or(Status::STALE_CLIENTID)?.locks;
        if beside >= limits::LOCKERS || count >= limits::LOCKS {
            return Err(Status::DELAY);
        }
        let bytes = locker_bytes(owner);
        self.take_or_clear(now, client.place, bytes)?;
        let made = self.add_locker(client, open, owner, handle);
        match made {
            Ok(place) => {
                self.count_locks(client, 0, 1);
                if let Some(shared) = self.shared.get_mut(file) {
                    shared.lockers = shared.lockers.saturating_add(1);
                }
                Ok((place, true))
            }
            Err(status) => {
                self.give(client.place, bytes);
                Err(status)
            }
        }
    }

    fn add_locker(
        &mut self,
        client: ClientKey,
        open: u32,
        owner: &[u8],
        handle: &Handle,
    ) -> Outcome<u32> {
        let name = copied(owner)?;
        self.lockers_by_name.reserve()?;
        self.lockers_by_number.reserve()?;
        self.lockers.reserve()?;
        let known = self.find_lockers(client, owner, handle).next();
        let known = known.map(|(_, locker)| (locker.number, locker.holding));
        let (number, holding) = match known {
            Some(known) => known,
            None => {
                let none = Holding {
                    runs: 0,
                    lockers: 0,
                };
                let holding = self.holdings.insert(none)?;
                self.number = self.number.wrapping_add(1);
                (self.number, holding)
            }
        };
        if let Some(holding) = self.holdings.get_mut(holding) {
            holding.lockers = holding.lockers.saturating_add(1);
        }
        let serial = self.next_serial();
        let next = self.opens.get(open).and_then(|open| open.lockers);
        let place = self.lockers.insert(Locker {
            serial,
            client: Some(client),
            owner: name,
            number,
            holding,
            open,
            sequence: 0,
            next,
        })?;
        let hash = self.owner_hash(client, owner, handle);
        self.lockers_by_name.insert(hash, place)?;
        self.lockers_by_number.insert(number, place)?;
        if let Some(open) = self.opens.get_mut(open) {
            open.lockers = Some(place);
        }
        Ok(place)
    }

    /// Finds the owner with this state, which is about the file with `handle`.
    fn find_locker(&self, client: ClientKey, state: &StateId, handle: &Handle) -> Outcome<u32> {
        let place = self.find_state(client, state)?;
        if place & LOCKER == 0 {
            return Err(Status::BAD_STATEID);
        }
        let place = place & !LOCKER;
        let locker = self.lockers.get(place).ok_or(Status::BAD_STATEID)?;
        let open = self.opens.get(locker.open).ok_or(Status::BAD_STATEID)?;
        match open.handle == *handle {
            true => Ok(place),
            false => Err(Status::BAD_STATEID),
        }
    }

    /// Finds out what is in the way of a lock that nobody takes (LOCKT). `find`
    /// looks for it, but for the locks of the owner with the number that it
    /// gets.
    pub fn test_lock(
        &mut self,
        now: u64,
        client: ClientKey,
        owner: &[u8],
        handle: &Handle,
        find: impl FnOnce(Option<u64>) -> Outcome<Option<Held>>,
    ) -> Result<(), Blocked> {
        self.check_grace()?;
        let known = self.find_lockers(client, owner, handle).next();
        let number = known.map(|(_, locker)| locker.number);
        match find(number)? {
            Some(held) => Err(self.blocked_by(now, &held)),
            None => Ok(()),
        }
    }

    /// Has an owner let go of bytes (LOCKU). `unlock` does it for the one with
    /// this number, and says how many runs of bytes it has left.
    pub fn unlock(
        &mut self,
        client: ClientKey,
        state: &StateId,
        handle: &Handle,
        unlock: impl FnOnce(&F, u64) -> Outcome<u32>,
    ) -> Outcome<StateId> {
        let place = self.find_locker(client, state, handle)?;
        let locker = self.lockers.get(place).ok_or(Status::SERVERFAULT)?;
        let open = self.opens.get(locker.open).ok_or(Status::SERVERFAULT)?;
        let file = open.files.iter().flatten().next().cloned();
        let file = file.ok_or(Status::SERVERFAULT)?;
        // Holes make more runs, too. There is room for them, but not for any
        // number.
        let known = self.client(client).ok_or(Status::STALE_CLIENTID)?;
        if known.locks >= limits::LOCKS.saturating_mul(2) {
            return Err(Status::DELAY);
        }
        let runs = unlock(&file, locker.number)?;
        self.locked(place, runs)
    }

    /// A client has no use for the state of an owner any more, which must not
    /// have locks, whichever of its states it took them with.
    pub(super) fn leave_locker(&mut self, place: u32) -> Outcome<()> {
        let locker = self.lockers.get(place).ok_or(Status::BAD_STATEID)?;
        let holding = self.holdings.get(locker.holding);
        if holding.is_some_and(|holding| holding.runs > 0) {
            return Err(Status::LOCKS_HELD);
        }
        self.free_locker(place);
        Ok(())
    }

    /// Has a state of an owner go, whose open stays. The owner has another one if
    /// it has locks.
    fn free_locker(&mut self, place: u32) {
        self.forget_locker(place);
        let Some(locker) = self.lockers.remove(place) else {
            return;
        };
        let Some(open) = self.opens.get_mut(locker.open) else {
            return;
        };
        if open.lockers == Some(place) {
            open.lockers = locker.next;
            return;
        }
        let mut at = open.lockers;
        while let Some(one) = at.and_then(|at| self.lockers.get_mut(at)) {
            if one.next == Some(place) {
                one.next = locker.next;
                return;
            }
            at = one.next;
        }
    }

    /// Nobody finds an owner of locks any more, and it counts for nobody. Its
    /// place stays taken. Returns the next one of the same open.
    pub(super) fn forget_locker(&mut self, place: u32) -> Option<u32> {
        let locker = self.lockers.get_mut(place)?;
        let next = locker.next;
        let Some(client) = locker.client.take() else {
            return next;
        };
        let owner = core::mem::take(&mut locker.owner);
        let (number, holding, open) = (locker.number, locker.holding, locker.open);
        let runs = self.leave_holding(holding);
        self.lockers_by_number.remove(number, place);
        if let Some((handle, file)) = self.opens.get(open).map(|one| (one.handle, one.link.file)) {
            let hash = self.owner_hash(client, &owner, &handle);
            self.lockers_by_name.remove(hash, place);
            if let Some(shared) = self.shared.get_mut(file) {
                shared.lockers = shared.lockers.saturating_sub(1);
            }
        }
        self.count_locks(client, runs.saturating_add(1), 0);
        let bytes = locker_bytes(&owner).saturating_add(run_bytes(runs));
        self.give(client.place, bytes);
        next
    }

    /// One state less is for what an owner has locked. Returns how many runs of
    /// bytes count no more, as it was the last one.
    fn leave_holding(&mut self, place: u32) -> u32 {
        let Some(holding) = self.holdings.get_mut(place) else {
            return 0;
        };
        holding.lockers = holding.lockers.saturating_sub(1);
        match holding.lockers {
            0 => self.holdings.remove(place).map_or(0, |gone| gone.runs),
            _ => 0,
        }
    }

    /// Takes the next owner of locks of an open that is gone. Returns its number
    /// if it is that of nobody else.
    pub(super) fn take_locker(&mut self, open: u32) -> Option<Option<u64>> {
        let open = self.opens.get_mut(open)?;
        let locker = self.lockers.remove(open.lockers?)?;
        open.lockers = locker.next;
        let is_used = self.lockers_by_number.find(locker.number).next().is_some();
        Some((!is_used).then_some(locker.number))
    }

    /// The owners of locks of a client.
    pub fn lockers(&self, client: ClientKey) -> impl Iterator<Item = AboutLocker<'_, F>> {
        let lockers = self.lockers.iter();
        let own = lockers.filter(move |(_, one)| one.client == Some(client));
        own.filter_map(|(place, one)| {
            let open = self.opens.get(one.open)?;
            Some(AboutLocker {
                state: self.state_id(place | LOCKER, one.serial, one.sequence),
                owner: &one.owner,
                file: open.files.iter().flatten().next()?,
                number: one.number,
            })
        })
    }
}
