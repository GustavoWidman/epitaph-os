//! What a client has open at its server, and what it wants to have open.
//!
//! The server knows an open by the file and by the owner who opened it, however
//! often that one did. So whoever opens and closes files here only counts, and
//! the client brings the server in line afterwards. That makes no difference
//! between a file that was closed and one whose opener was killed before the
//! server answered: both are open there and wanted by nobody.
//!
//! Nothing here takes memory. When there is no place for another file, the
//! caller makes a larger [`Room`] and hands it in.

use alloc::vec::Vec;

use crate::{
    answer::{Answer, Opened},
    client::Standing,
    handle::{Handle, StateId},
    hash,
    locks::Base,
    next_pause,
    ops::share,
    status::{Failure, Status},
    Result,
};

const NONE: u32 = u32::MAX;

impl OpenId {
    /// That of no open.
    pub const NONE: OpenId = OpenId {
        index: NONE,
        age: 0,
    };
}

/// An open that somebody has. It is over with the last close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenId {
    index: u32,
    /// Another one for each file that has the same place.
    age: u32,
}

impl OpenId {
    /// Which one it is of all that the client has now.
    pub fn place(self) -> u32 {
        self.index
    }
}

/// An open as another client can go on with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownOpen {
    pub owner: u64,
    pub handle: Handle,
    pub state: StateId,
    /// What the server has it open for.
    pub held: u32,
}

/// Whether the server knows an open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    Good,
    /// The server restarted, and the client may have it back.
    Reclaim,
    /// Something said that the server does not know it any more.
    Doubt,
    /// The server took it away, and waits to hear that the client knows.
    Revoked,
    /// The server does not have it. It has to be opened again, as others may
    /// have changed the file.
    Shut,
    /// It cannot be opened again.
    Lost(Status),
}

/// What has to be done about an open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    Reclaim,
    Reopen,
    Test,
    /// The server does this only if the state is not in use, so it also tells
    /// whether it is.
    Free,
    Close,
    Downgrade(u32),
    /// Give back a delegation that nobody asked for or that is wanted back.
    Return(StateId),
}

/// The opens that are on their way for callers, which have numbers in the order
/// in which they began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Openings {
    pub next: u64,
    pub oldest: Option<u64>,
}

/// Something to do about an open, which stays in the table until it is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Task {
    pub id: OpenId,
    pub work: Work,
    pub state: StateId,
    /// What it is open for. See [`share`].
    pub access: u32,
}

#[derive(Clone, Copy, Debug)]
struct Open {
    age: u32,
    /// The next one with the same hash, or the next free one.
    next: u32,
    is_live: bool,
    owner: u64,
    handle: Handle,
    state: StateId,
    /// It is only another state that the server had for an open, and maybe has
    /// instead. The replies to two opens can come in the other order, and what
    /// happened in between is not known.
    is_former: bool,
    /// The server does not have a state of it any more that it did not close.
    /// The reply to an open from before may still name that one, which nobody
    /// could tell from a new one once this is forgotten.
    is_torn: bool,
    /// What the server has it open for.
    held: u32,
    /// What the client has asked for itself with no answer yet. The server may
    /// have it open for that as well.
    unsure: u32,
    /// The client has lost track of what happened to `state` before, so the
    /// server may have it open for more than anybody knows.
    is_vague: bool,
    /// How many of the changes that made `state` what it is have been heard of.
    /// There are as many as its number says.
    heard: u32,
    /// As it was after the last downgrade. An open from before has nothing left
    /// of what it asked for.
    reduced: StateId,
    reducing: Reducing,
    /// The server has a later state than `state`.
    is_behind: bool,
    /// Some of its changes have not been heard of, so the reply to an open may
    /// be on its way. It is one from before this number.
    waits_for: Option<u64>,
    /// How many have it open to read, to write and for both.
    users: [u32; 3],
    /// How many owners have locks on it, which the server has to forget before
    /// it is closed.
    locks: u32,
    /// The state that these belong to, unless the server lost it.
    locked: Option<StateId>,
    health: Health,
    delegation: Option<StateId>,
    is_queued: bool,
    /// How it is counted among the ill and those to be had back.
    counted: (bool, bool),
    /// A request about it is on its way.
    is_busy: bool,
    /// It came into doubt after that request was sent.
    is_doubted_since: bool,
    not_before: u64,
    /// The last one after the server said "not now".
    pause: u64,
}

/// What it takes to have a file open for less. A server may reduce an open only
/// to what it was once opened for by itself, which is lost when the client has
/// it back or opens it again for all that it is wanted for. To have each file
/// back once for each way to open it would avoid that, with up to three
/// requests for each file after a restart, most of them for nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reducing {
    /// To ask.
    Plain,
    /// To open it once more, for this alone, as the server refused.
    Needs(u32),
    /// To ask again. After another refusal it stays as it is.
    Has(u32),
}

/// Memory for opens.
#[derive(Debug, Default)]
pub struct Room {
    opens: Vec<Open>,
    /// The first of those with each hash. As many as a power of two.
    buckets: Vec<u32>,
    /// A ring of those with something to do. Each is in it once at most.
    queue: Vec<u32>,
}

impl Room {
    /// Room for so many opens at least.
    pub fn new(count: usize) -> Result<Room> {
        let count = count.next_power_of_two().max(16);
        let mut room = Room::default();
        room.opens.try_reserve_exact(count)?;
        room.buckets.try_reserve_exact(count)?;
        room.queue.try_reserve_exact(count)?;
        room.opens.resize(count, Open::FREE);
        room.buckets.resize(count, NONE);
        room.queue.resize(count, NONE);
        Ok(room)
    }

    fn bucket(&self, owner: u64, handle: &Handle) -> usize {
        let owner = owner.to_ne_bytes();
        let hash = hash(owner.iter().chain(handle.as_slice()));
        (hash ^ hash >> 32) as usize & (self.buckets.len() - 1)
    }
}

#[derive(Debug, Default)]
pub struct Opens {
    room: Room,
    /// The first free one.
    free: u32,
    count: usize,
    first_queued: usize,
    queued: usize,
    /// How many keep the client from going on.
    ill: usize,
    /// How many of those the client waits to have back.
    reclaims: usize,
    /// See [`take_found`](Self::take_found).
    has_found: bool,
    /// See [`take_replaced`](Self::take_replaced).
    has_replaced: bool,
    grace: Option<Grace>,
}

/// The server opens nothing, as others may still have back what they had. It
/// says so of any file, so it is asked for one after the other until it opens
/// one.
#[derive(Clone, Copy, Debug)]
struct Grace {
    pause: u64,
    not_before: u64,
    is_asked: bool,
}

impl Open {
    const FREE: Open = Open {
        age: 0,
        next: NONE,
        is_live: false,
        owner: 0,
        handle: Handle::NONE,
        state: StateId::ANONYMOUS,
        is_former: false,
        is_torn: false,
        held: 0,
        unsure: 0,
        is_vague: false,
        heard: 0,
        reduced: StateId::ANONYMOUS,
        reducing: Reducing::Plain,
        is_behind: false,
        waits_for: None,
        users: [0; 3],
        locks: 0,
        locked: None,
        health: Health::Good,
        delegation: None,
        is_queued: false,
        counted: (false, false),
        is_busy: false,
        is_doubted_since: false,
        not_before: 0,
        pause: 0,
    };

    /// What its users have it open for.
    fn wanted(&self) -> u32 {
        let modes = self.users.iter().zip(1..);
        modes.fold(0, |all, (&count, mode)| {
            all | if count > 0 { mode } else { 0 }
        })
    }

    /// What is to be done about it. `is_complete` is whether the client has
    /// said that it wants nothing more back.
    fn work(&self, is_complete: bool) -> Option<Work> {
        if self.is_busy || self.is_spent() {
            return None;
        }
        let wanted = self.wanted();
        match self.health {
            _ if wanted == 0 && self.locks > 0 => None,
            Health::Good | Health::Doubt if wanted == 0 => {
                Some(self.delegation.map_or(Work::Close, Work::Return))
            }
            Health::Good => match self.delegation {
                Some(state) => Some(Work::Return(state)),
                None if self.is_short() => is_complete.then_some(Work::Reopen),
                None => {
                    let is_vague = self.is_vague && wanted != share::BOTH;
                    let has_more = wanted != self.held | self.unsure;
                    if !is_vague && !has_more {
                        None
                    } else if self.reducing == Reducing::Needs(wanted) {
                        is_complete.then_some(Work::Reopen)
                    } else {
                        Some(Work::Downgrade(wanted))
                    }
                }
            },
            Health::Reclaim => (!is_complete).then_some(Work::Reclaim),
            Health::Doubt => Some(Work::Test),
            Health::Revoked => Some(Work::Free),
            Health::Shut => is_complete.then_some(Work::Reopen),
            Health::Lost(_) => (wanted == 0 && self.held != 0).then_some(Work::Close),
        }
    }

    fn standing(&self) -> Standing {
        let is_known = self.unsure == 0 && !self.is_behind && !self.is_former;
        let is_idle = !self.is_busy && self.delegation.is_none() && self.work(true).is_none();
        match self.health {
            // The server has nothing of it.
            _ if self.is_spent() => Standing::Settled,
            Health::Good if is_known && is_idle => Standing::Settled,
            Health::Lost(_) if is_idle => Standing::Lost,
            _ => Standing::Owes,
        }
    }

    /// Whether the server has it open for less than its users want. That is so
    /// if it is another open than the one that some of them had, or if it was
    /// reduced before the client knew of them.
    fn is_short(&self) -> bool {
        self.wanted() & !self.held != 0
    }

    /// Nobody wants it and the server does not have it.
    fn is_spent(&self) -> bool {
        let is_known = match self.health {
            Health::Good | Health::Doubt | Health::Revoked => true,
            Health::Lost(_) => self.held != 0,
            _ => false,
        };
        let is_wanted = self.wanted() != 0 || self.locks > 0;
        !is_wanted && !is_known && !self.is_busy && self.unsure == 0
    }

    /// It can be forgotten.
    fn is_over(&self) -> bool {
        self.is_spent() && !self.is_torn
    }

    /// Whether the server has something else in the place of what the locks
    /// belong to. It says so once.
    fn loses_locks(&mut self) -> bool {
        if self.locks == 0 {
            return false;
        }
        let is_there = self.health == Health::Good;
        let is_gone = matches!(self.health, Health::Shut | Health::Lost(_));
        let is_other = |locked: &StateId| locked.other != self.state.other || is_gone;
        let is_lost = self.locked.as_ref().is_some_and(is_other);
        if is_lost {
            self.locked = None;
        }
        if is_there {
            self.locked = Some(self.state);
        }
        is_lost
    }

    /// The server may be asked again after a while.
    fn postpone(&mut self, now: u64) {
        self.pause = next_pause(self.pause);
        self.not_before = now.saturating_add(self.pause);
    }

    /// Whether the replies to some opens have not come that matter to `work`.
    fn misses_a_reply(&self, work: Work) -> bool {
        let is_missing = self.is_behind || self.heard < self.state.sequence;
        matches!(work, Work::Close | Work::Downgrade(_)) && is_missing
    }

    /// Whether the reply to an open from before has not come.
    fn is_waiting(&self, openings: Openings) -> bool {
        let waits_for = self.waits_for.zip(openings.oldest);
        waits_for.is_some_and(|(number, oldest)| oldest < number)
    }

    /// Whether it keeps the client from going on. One that nobody uses does not,
    /// and may itself wait for the reply to a caller.
    fn is_ill(&self) -> bool {
        match self.health {
            Health::Good => self.is_short(),
            Health::Lost(_) => false,
            _ => self.wanted() != 0,
        }
    }
}

impl Opens {
    /// How many more there is room for.
    pub fn left(&self) -> usize {
        self.room.opens.len() - self.count
    }

    /// How many there are.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Whether the server has nothing open for the client.
    pub fn are_spent(&self) -> bool {
        let mut opens = self.room.opens.iter();
        self.count == 0 || opens.all(|open| !open.is_live || open.is_spent())
    }

    /// Moves to `room` if it is larger. Returns the one that is not in use any
    /// more.
    pub fn grow(&mut self, mut room: Room) -> Room {
        let old = self.room.opens.len();
        if room.opens.len() <= old {
            return room;
        }
        room.opens[..old].copy_from_slice(&self.room.opens);
        for at in 0..self.queued {
            room.queue[at] = self.room.queue[(self.first_queued + at) % old];
        }
        self.first_queued = 0;
        let old = core::mem::replace(&mut self.room, room);
        self.free = NONE;
        for index in (0..self.room.opens.len() as u32).rev() {
            self.link(index);
        }
        old
    }

    /// Puts one in the list where it belongs.
    fn link(&mut self, index: u32) {
        let open = &self.room.opens[index as usize];
        let head = match open.is_live {
            true => {
                let bucket = self.room.bucket(open.owner, &open.handle);
                &mut self.room.buckets[bucket]
            }
            false => &mut self.free,
        };
        self.room.opens[index as usize].next = core::mem::replace(head, index);
    }

    fn find(&self, owner: u64, handle: &Handle) -> Option<u32> {
        if self.count == 0 {
            return None;
        }
        let mut at = self.room.buckets[self.room.bucket(owner, handle)];
        while let Some(open) = self.room.opens.get(at as usize) {
            if open.owner == owner && open.handle == *handle && !open.is_former {
                return Some(at);
            }
            at = open.next;
        }
        None
    }

    fn get(&mut self, id: OpenId) -> Option<&mut Open> {
        let open = self.room.opens.get_mut(id.index as usize)?;
        (open.is_live && open.age == id.age).then_some(open)
    }

    /// The server opened a file. `is_wanted` is whether the one who asked for
    /// it is still there. Returns `None` if there is no room, which there is
    /// when somebody looked before asking.
    pub fn opened(
        &mut self,
        owner: u64,
        handle: Handle,
        access: u32,
        opened: &Opened,
        is_wanted: bool,
    ) -> Option<OpenId> {
        let index = match self.find(owner, &handle) {
            Some(index) => index,
            None => self.insert(owner, handle, opened.state)?,
        };
        let access = access & share::BOTH;
        let open = &mut self.room.opens[index as usize];
        open.users[access.max(1) as usize - 1] += u32::from(is_wanted);
        let health = open.health;
        let is_known = open.state.other == opened.state.other;
        let may_be_old = open.is_torn && health == Health::Shut;
        let former = open.learn(opened, access);
        if is_known {
            // What is wrong with it may have come after this reply was sent.
            open.health = health;
            if matches!(health, Health::Shut | Health::Reclaim) {
                open.held = 0;
            }
        } else if may_be_old {
            open.health = Health::Doubt;
        }
        let id = OpenId {
            index,
            age: open.age,
        };
        self.touch(index);
        self.keep_former(index, former);
        Some(id)
    }

    /// Keeps a state of an open until the server has said what became of it. If
    /// there is no room it is forgotten, and the server has it for as long as
    /// the client is there.
    fn keep_former(&mut self, index: u32, state: Option<StateId>) {
        let Open { owner, handle, .. } = self.room.opens[index as usize];
        let Some(former) = state.and_then(|state| self.insert(owner, handle, state)) else {
            return;
        };
        let open = &mut self.room.opens[former as usize];
        (open.is_former, open.health) = (true, Health::Revoked);
        self.touch(former);
    }

    /// What came of freeing a state that the server had for an open.
    /// `is_there` is whether it still has it.
    fn settle(&mut self, index: u32, is_there: bool) {
        let former = self.room.opens[index as usize];
        let last = self.find(former.owner, &former.handle);
        let state = former.state;
        let mut rest = None;
        if let Some(last) = last {
            let open = &mut self.room.opens[last as usize];
            let may_be_there =
                matches!(open.health, Health::Good | Health::Doubt | Health::Revoked);
            match (is_there, open.state.other == state.other) {
                (true, true) => {}
                (true, false) => {
                    // The other one may wait to be freed.
                    rest = may_be_there.then_some(open.state);
                    open.state = state;
                    open.health = Health::Good;
                    open.start_over();
                }
                // The server may have neither.
                (false, _) if open.health == Health::Good => open.health = Health::Doubt,
                (false, _) => {}
            }
            self.touch(last);
        }
        let open = &mut self.room.opens[index as usize];
        match rest {
            Some(rest) => open.state = rest,
            None if is_there && last.is_none() => {
                (open.is_former, open.is_torn) = (false, true);
                open.health = Health::Good;
                open.start_over();
            }
            None => open.health = Health::Shut,
        }
    }

    fn insert(&mut self, owner: u64, handle: Handle, state: StateId) -> Option<u32> {
        let index = match self.left() {
            0 => return None,
            _ => self.free,
        };
        let open = &mut self.room.opens[index as usize];
        self.free = open.next;
        *open = Open {
            age: open.age.wrapping_add(1),
            is_live: true,
            owner,
            handle,
            state,
            // The server may have had it open before, for others.
            is_vague: true,
            // It may still be in the queue from its last life.
            is_queued: open.is_queued,
            ..Open::FREE
        };
        self.count += 1;
        self.link(index);
        Some(index)
    }

    fn remove(&mut self, index: u32) {
        let open = self.room.opens[index as usize];
        let bucket = self.room.bucket(open.owner, &open.handle);
        let mut at = self.room.buckets[bucket];
        if at == index {
            self.room.buckets[bucket] = open.next;
        } else {
            while self.room.opens[at as usize].next != index {
                at = self.room.opens[at as usize].next;
            }
            self.room.opens[at as usize].next = open.next;
        }
        self.room.opens[index as usize].is_live = false;
        self.count -= 1;
        self.link(index);
    }

    /// One of its users is done with an open.
    pub fn close(&mut self, id: OpenId, access: u32) {
        if let Some(open) = self.get(id) {
            let count = &mut open.users[(access & share::BOTH).max(1) as usize - 1];
            *count = count.saturating_sub(1);
            self.touch(id.index);
        }
    }

    /// What names an open at the server, in its latest state. An error is why
    /// it was lost.
    pub fn state(&self, id: OpenId) -> core::result::Result<StateId, Status> {
        let open = self.room.opens.get(id.index as usize);
        match open.filter(|open| open.is_live && open.age == id.age) {
            None => Err(Status::BAD_STATEID),
            Some(open) => match open.health {
                Health::Lost(status) => Err(status),
                _ => Ok(open.state.latest()),
            },
        }
    }

    /// The server did not know `state`, with which somebody used an open.
    pub fn doubt(&mut self, id: OpenId, state: StateId) {
        if let Some(open) = self.get(id) {
            if open.state.other == state.other {
                open.is_doubted_since = true;
                if open.health == Health::Good {
                    open.health = Health::Doubt;
                    self.touch(id.index);
                }
            }
        }
    }

    /// The server wants a delegation back. Returns whether there is one.
    pub fn recall(&mut self, state: &StateId) -> bool {
        let mut opens = self.room.opens.iter();
        let has = |open: &&Open| {
            let given = open.delegation;
            open.is_live && given.is_some_and(|given| given.other == state.other)
        };
        opens.any(|open| has(&open))
    }

    /// The file of a task, and the owner who has it open.
    pub fn whose(&self, task: &Task) -> Option<(u64, Handle)> {
        self.file(task.id)
    }

    /// The owner and the file of an open.
    pub fn file(&self, id: OpenId) -> Option<(u64, Handle)> {
        let open = self.room.opens.get(id.index as usize)?;
        (open.is_live && open.age == id.age).then_some((open.owner, open.handle))
    }

    /// The server lost some of them or all.
    pub fn lose(&mut self, how: Loss) {
        self.grace = None;
        for index in 0..self.room.opens.len() as u32 {
            let open = &mut self.room.opens[index as usize];
            if !open.is_live {
                continue;
            }
            open.not_before = 0;
            open.is_doubted_since = true;
            open.health = match (how, open.health) {
                (Loss::Some, Health::Good) => Health::Doubt,
                (Loss::Some, health) | (_, health @ Health::Lost(_)) => health,
                // What it did not have for certain it must not claim.
                (Loss::Restart, Health::Good | Health::Reclaim) => Health::Reclaim,
                _ => Health::Shut,
            };
            if how != Loss::Some {
                open.locked = None;
                (open.held, open.unsure) = (0, 0);
                open.delegation = None;
                open.is_torn = false;
            }
            self.touch(index);
        }
    }

    /// The requests about opens that were on their way are gone with their
    /// session.
    pub fn forget_requests(&mut self) {
        self.grace = None;
        for index in 0..self.room.opens.len() as u32 {
            let open = &mut self.room.opens[index as usize];
            if open.is_live && open.is_busy {
                open.is_busy = false;
                self.touch(index);
            }
        }
    }

    /// A request about one did not come to anything, for no reason of its own.
    pub fn release(&mut self, task: &Task) {
        self.grace = None;
        if let Some(open) = self.get(task.id) {
            open.is_busy = false;
            self.touch(task.id.index);
        }
    }

    /// Whether another client could go on with them.
    pub fn standing(&self) -> Standing {
        let opens = self.room.opens.iter().filter(|open| open.is_live);
        let worst = opens.map(Open::standing).max();
        worst.unwrap_or(Standing::Settled)
    }

    /// The first one at the place `from` or behind it that the server has.
    pub fn next_known(&self, from: u32) -> Option<(OpenId, KnownOpen)> {
        let mut opens = self.room.opens.iter().skip(from as usize).zip(from..);
        let (open, index) = opens.find(|(open, _)| open.is_live && !open.is_spent())?;
        let id = OpenId {
            index,
            age: open.age,
        };
        let known = KnownOpen {
            owner: open.owner,
            handle: open.handle,
            state: open.state,
            held: open.held,
        };
        Some((id, known))
    }

    /// Goes on with an open that nobody here has yet. `None` if there is no
    /// room, or if there is one of the same owner and file.
    pub fn go_on(&mut self, known: &KnownOpen) -> Option<OpenId> {
        if self.find(known.owner, &known.handle).is_some() {
            return None;
        }
        let index = self.insert(known.owner, known.handle, known.state)?;
        let open = &mut self.room.opens[index as usize];
        // If it could be open for more, it is open for both already.
        (open.held, open.is_vague) = (known.held & share::BOTH, false);
        open.heard = known.state.sequence;
        Some(OpenId {
            index,
            age: open.age,
        })
    }

    /// One more has it open for `access`, for which the server has it.
    pub fn join(&mut self, id: OpenId, access: u32) {
        if let Some(open) = self.get(id) {
            open.users[(access & share::BOTH).max(1) as usize - 1] += 1;
            self.touch(id.index);
        }
    }

    /// Whether some of them have to be put right before the client goes on.
    pub fn are_ill(&self) -> bool {
        self.ill > 0
    }

    /// Whether something was lost or freed since this was last asked.
    pub fn take_found(&mut self) -> bool {
        core::mem::take(&mut self.has_found)
    }

    /// Whether the server lost a file with locks since this was last asked, of
    /// which it may have said nothing.
    pub fn take_replaced(&mut self) -> bool {
        core::mem::take(&mut self.has_replaced)
    }

    /// One more owner has locks on an open file, until [`Opens::unlocked`].
    pub fn locked(&mut self, id: OpenId) {
        if let Some(open) = self.get(id) {
            open.locks += 1;
            self.touch(id.index);
        }
    }

    pub fn unlocked(&mut self, id: OpenId) {
        if let Some(open) = self.get(id) {
            open.locks = open.locks.saturating_sub(1);
            open.locked = open.locked.filter(|_| open.locks > 0);
            self.touch(id.index);
        }
    }

    /// How an open is for those with locks on it.
    pub fn base(&self, id: OpenId) -> Base {
        let open = self.room.opens.get(id.index as usize);
        let open = open.filter(|open| open.is_live && open.age == id.age);
        match open.map(|open| open.health) {
            Some(Health::Good) => Base::There,
            Some(Health::Reclaim | Health::Doubt | Health::Revoked) => Base::Unsure,
            Some(Health::Shut | Health::Lost(_)) | None => Base::Gone,
        }
    }

    /// Whether the client waits to have some back.
    pub fn are_reclaimed(&self) -> bool {
        self.reclaims == 0
    }

    /// Follows a change of one: counts it anew, puts it in the queue if there
    /// is something to do about it, and lets it go if it is over.
    fn touch(&mut self, index: u32) {
        let size = self.room.queue.len();
        let open = &mut self.room.opens[index as usize];
        self.has_replaced |= open.loses_locks();
        let is_over = open.is_over();
        let is_reclaim = !open.is_spent() && open.health == Health::Reclaim;
        let counts = (!is_over && open.is_ill(), is_reclaim);
        let (was_ill, was_reclaim) = core::mem::replace(&mut open.counted, counts);
        self.ill = self.ill + usize::from(counts.0) - usize::from(was_ill);
        self.reclaims = self.reclaims + usize::from(counts.1) - usize::from(was_reclaim);
        if is_over {
            return self.remove(index);
        }
        let has_work = open.work(false).or(open.work(true)).is_some();
        if (has_work || open.is_spent()) && !open.is_queued {
            open.is_queued = true;
            self.room.queue[(self.first_queued + self.queued) % size] = index;
            self.queued += 1;
        }
    }

    fn unqueue(&mut self) -> Option<u32> {
        if self.queued == 0 {
            return None;
        }
        let index = self.room.queue[self.first_queued];
        self.first_queued = (self.first_queued + 1) % self.room.queue.len();
        self.queued -= 1;
        self.room.opens[index as usize].is_queued = false;
        Some(index)
    }

    /// The next thing to do, which is on its way from here on. `is_complete`
    /// is whether the client has said that it wants nothing more back.
    pub fn next_task(&mut self, now: u64, is_complete: bool, openings: Openings) -> Option<Task> {
        for _ in 0..self.queued {
            let index = self.unqueue()?;
            let open = &mut self.room.opens[index as usize];
            if !open.is_live {
                continue;
            }
            if open.is_spent() {
                open.waits_for.get_or_insert(openings.next);
                open.is_torn = open.is_waiting(openings);
                self.touch(index);
                continue;
            }
            let work = match open.work(is_complete) {
                Some(work) if open.not_before <= now => work,
                // Its time comes.
                _ => {
                    self.touch(index);
                    continue;
                }
            };
            let is_claim = matches!(work, Work::Reclaim | Work::Reopen);
            if is_claim {
                if let Some(grace) = &mut self.grace {
                    if grace.is_asked || now < grace.not_before {
                        self.touch(index);
                        continue;
                    }
                    grace.is_asked = true;
                }
            }
            if open.misses_a_reply(work) {
                // Somebody may be about to hear that they have it open.
                open.waits_for.get_or_insert(openings.next);
                if open.is_waiting(openings) {
                    self.touch(index);
                    continue;
                }
            }
            let is_change = matches!(work, Work::Close | Work::Downgrade(_));
            if is_change && core::mem::take(&mut open.is_behind) {
                open.state = open.state.next();
            }
            let mut access = open.wanted();
            if is_claim {
                access |= open.unsure;
                open.unsure = access;
            }
            open.is_busy = true;
            open.is_doubted_since = false;
            open.waits_for = None;
            return Some(Task {
                id: OpenId {
                    index,
                    age: open.age,
                },
                work,
                state: open.state,
                access,
            });
        }
        None
    }

    /// When the next thing may be done that has to wait for a while.
    pub fn next_time(&self, is_complete: bool, openings: Openings) -> Option<u64> {
        let size = self.room.queue.len();
        let queued = (0..self.queued).map(|at| self.room.queue[(self.first_queued + at) % size]);
        let opens = queued.map(|index| &self.room.opens[index as usize]);
        let due = opens.filter_map(|open| {
            let work = open.work(is_complete).filter(|_| open.is_live)?;
            if open.misses_a_reply(work) && open.is_waiting(openings) {
                return None;
            }
            let grace = self.grace.as_ref();
            match grace.filter(|_| matches!(work, Work::Reclaim | Work::Reopen)) {
                None => Some(open.not_before),
                Some(grace) if grace.is_asked => None,
                Some(grace) => Some(grace.not_before.max(open.not_before)),
            }
        });
        due.min()
    }

    /// What came of a task that ends with a status.
    pub fn done(&mut self, now: u64, task: &Task, answer: Answer<()>) {
        let Some(open) = self.get(task.id) else {
            return;
        };
        open.is_busy = false;
        let status = match answer {
            Ok(()) => Status::OK,
            Err(Failure::Status(status)) => status,
            // The client does not know. Asking again tells.
            Err(Failure::Error(_)) => Status::DELAY,
        };
        let is_same = open.state.other == task.state.other;
        if matches!(status, Status::DELAY | Status::GRACE) {
            open.postpone(now);
        } else {
            open.pause = 0;
            // The server says so of a state until it is freed.
            let mut has_found = matches!(task.work, Work::Free);
            match task.work {
                Work::Return(state) => {
                    if open
                        .delegation
                        .is_some_and(|given| given.other == state.other)
                    {
                        open.delegation = None;
                    }
                }
                Work::Free if open.is_former => {
                    self.settle(task.id.index, status == Status::LOCKS_HELD);
                }
                // Somebody opened the file while this was on its way, and the
                // server gave that open a name of its own.
                _ if !is_same => {}
                Work::Test => {
                    open.health = match status {
                        Status::OK if open.is_doubted_since => Health::Doubt,
                        Status::OK => Health::Good,
                        // The server has forgotten all about it.
                        Status::BAD_STATEID | Status::STALE_STATEID => Health::Shut,
                        _ => Health::Revoked,
                    };
                    if status != Status::OK {
                        (open.held, open.is_torn) = (0, true);
                        has_found = true;
                    }
                }
                Work::Free => {
                    open.health = Health::Shut;
                    (open.held, open.is_torn) = (0, true);
                }
                // The reply to an open that changed it is on its way, or was
                // lost.
                Work::Close | Work::Downgrade(_) if status == Status::OLD_STATEID => {
                    if open.state == task.state {
                        open.postpone(now);
                        open.is_behind = true;
                    }
                }
                Work::Close => {
                    // The server keeps one that it took away until it is freed.
                    has_found |= status.has_revoked_state();
                    open.health = match status.has_revoked_state() {
                        true => Health::Revoked,
                        false => Health::Shut,
                    };
                    open.held = 0;
                    // If that state was gone, what the client asked for may
                    // have made another one.
                    match status {
                        Status::OK => open.unsure = 0,
                        _ => open.is_torn = true,
                    }
                }
                Work::Downgrade(_) if status.has_lost_state() => {
                    open.health = Health::Doubt;
                }
                Work::Downgrade(access)
                    if status == Status::INVAL && open.reducing != Reducing::Has(access) =>
                {
                    open.reducing = Reducing::Needs(access);
                }
                Work::Downgrade(access) if status != Status::OK => open.settle_for(access),
                Work::Downgrade(_) | Work::Reclaim | Work::Reopen => {}
            }
            self.has_found |= has_found;
        }
        self.touch(task.id.index);
    }

    /// What came of an attempt to have an open back, or to open it again.
    pub fn reopened(&mut self, now: u64, task: &Task, answer: Answer<Opened>) {
        let is_grace = answer == Err(Failure::Status(Status::GRACE));
        self.grace = match self.grace {
            _ if !is_grace => None,
            // This one was asked for before the pause.
            Some(grace) if !grace.is_asked => Some(grace),
            last => {
                let pause = next_pause(last.map_or(0, |last| last.pause));
                Some(Grace {
                    pause,
                    not_before: now.saturating_add(pause),
                    is_asked: false,
                })
            }
        };
        let Some(open) = self.get(task.id) else {
            return;
        };
        open.is_busy = false;
        let mut former = None;
        match answer {
            _ if is_grace => {}
            Ok(opened) => {
                open.unsure = 0;
                open.pause = 0;
                former = open.learn(&opened, task.access);
                if open.is_doubted_since {
                    // It may have been taken away before this reply was heard.
                    open.health = Health::Doubt;
                }
                if open.reducing == Reducing::Needs(task.access) {
                    open.reducing = Reducing::Has(task.access);
                }
            }
            Err(Failure::Status(Status::DELAY)) | Err(Failure::Error(_)) => open.postpone(now),
            // It is open, only for more than that.
            Err(Failure::Status(_))
                if open.health == Health::Good && open.reducing == Reducing::Needs(task.access) =>
            {
                open.settle_for(task.access);
            }
            Err(Failure::Status(status)) => {
                open.unsure = 0;
                open.health = match (task.work, status) {
                    // It is too late for that, or the server does not believe
                    // it.
                    (
                        Work::Reclaim,
                        Status::NO_GRACE | Status::RECLAIM_BAD | Status::RECLAIM_CONFLICT,
                    ) => Health::Shut,
                    _ => Health::Lost(status),
                }
            }
        }
        self.touch(task.id.index);
        self.keep_former(task.id.index, former);
    }

    /// The state of an open changed with a downgrade.
    pub fn downgraded(&mut self, now: u64, task: &Task, answer: Answer<StateId>) {
        if let (Ok(state), Some(open)) = (answer, self.get(task.id)) {
            if state.is_after(&open.state) {
                open.follow(state);
                open.reduced = state;
                open.settle_for(task.access);
            }
        }
        self.done(now, task, answer.map(drop));
    }
}

/// What a server lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loss {
    /// Some of what the client had, or all.
    Some,
    /// All, but the client may have it back.
    Restart,
    /// All, for good.
    All,
}

impl Open {
    /// Nothing is known of a state but its name.
    fn start_over(&mut self) {
        self.reduced = StateId::ANONYMOUS;
        self.reducing = Reducing::Plain;
        (self.held, self.heard) = (0, 0);
        self.is_behind = false;
        self.is_vague = true;
    }

    /// The server has it open for this. If it did not want to reduce it, it is
    /// open for more than anybody wants, which harms nobody.
    fn settle_for(&mut self, access: u32) {
        (self.held, self.unsure, self.is_vague) = (access, 0, false);
        self.reducing = Reducing::Plain;
    }

    /// The state changed to `state` once.
    fn follow(&mut self, state: StateId) {
        self.heard = self.heard.saturating_add(1);
        self.waits_for = None;
        if state.other != self.state.other || state.is_after(&self.state) {
            self.state = state;
            self.is_behind = false;
        }
        self.is_vague &= self.heard < self.state.sequence;
    }

    /// Takes over what the server says of it. Returns the state that it had, if
    /// the server may have that one instead.
    fn learn(&mut self, opened: &Opened, access: u32) -> Option<StateId> {
        let state = opened.state;
        let mut former = None;
        if state.other != self.state.other {
            if matches!(self.health, Health::Good | Health::Doubt | Health::Revoked) {
                former = Some(self.state);
                self.is_torn = true;
            }
            self.start_over();
        }
        self.follow(state);
        // The replies to two opens can come in the other order.
        if self.reduced.other != state.other || state.is_after(&self.reduced) {
            self.held |= access;
        }
        self.health = Health::Good;
        self.not_before = 0;
        if let Some(delegation) = opened.delegation {
            self.delegation = Some(delegation.state);
        }
        former
    }
}
