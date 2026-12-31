//! The locks that a client has at its server.
//!
//! Which bytes are locked is for the owner of the client to know, who asks for
//! one lock of a [`LockId`] after the other. Here is what the server calls them
//! together, and what has to be done about them: they are had back after a
//! restart of the server, one after the other, looked for if the server says
//! that something is lost, and let go when nobody wants them. A lock that the
//! server does not have any more is lost. It is not taken anew, as others may
//! have had it in between and changed the file.
//!
//! As with [opens](crate::opens), nothing here takes memory.

use alloc::vec::Vec;

use crate::{
    answer::Answer,
    client::Standing,
    handle::StateId,
    next_pause,
    opens::OpenId,
    ops::{Locker, Range},
    status::{Failure, Status},
    Result,
};

pub const WHOLE: Range = Range {
    start: 0,
    len: Range::TO_END,
};

/// All that one owner locks of one open file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockId {
    index: u32,
    /// Another one for each that has the same place.
    age: u32,
}

impl LockId {
    /// Which one it is of all that the client has now.
    pub fn place(self) -> u32 {
        self.index
    }
}

/// The locks of one owner as another client can go on with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownLocks {
    pub name: u64,
    pub open: OpenId,
    /// `None` if the server has given them no name yet.
    pub state: Option<StateId>,
}

/// Bytes that are locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub range: Range,
    pub is_write: bool,
}

/// A lock that a caller asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Locking {
    pub id: LockId,
    pub range: Range,
}

/// How an open is that somebody has locks on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    There,
    /// It is not known yet whether the server has it, or may have it back.
    Unsure,
    /// The server lost it, and all locks with it.
    Gone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    Good,
    /// The server restarted, and the client may have them back.
    Reclaim,
    /// Something said that the server does not know them any more.
    Doubt,
    /// The server took them away, and waits to hear that the client knows.
    Revoked,
    /// They are gone. Whether the owner was told of that.
    Lost(bool),
}

/// Something that the owner of the client has to hear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    /// To say with [`Client::found_lock`](crate::client::Client::found_lock)
    /// what is locked from this byte on.
    Find { from: u64 },
    /// All of them are lost.
    Lost,
    /// The server has nothing locked any more that was let go, and nothing is
    /// under way of what a caller asked for who gave up, or whose time was over,
    /// or who did not want the lock.
    Settled,
    /// The server has none of them any more, after
    /// [`Client::leave_locks`](crate::client::Client::leave_locks).
    Gone,
    /// One that was in the way may be free.
    MayBeFree,
}

/// What has to be done about locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockWork {
    Reclaim(Span),
    Unlock(Range),
    /// Let go of all.
    Leave,
    Test,
    Free,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockTask {
    pub id: LockId,
    pub open: OpenId,
    pub work: LockWork,
    /// `None` if the server has given them no name yet.
    pub state: Option<StateId>,
    /// The name of their owner at the server.
    pub name: u64,
}

#[derive(Clone, Copy, Debug)]
struct Locks {
    age: u32,
    is_live: bool,
    name: u64,
    open: OpenId,
    state: Option<StateId>,
    health: Health,
    /// A request of a caller is under way.
    is_asked: bool,
    /// What a caller was granted who has not said yet what becomes of it.
    granted: Option<Range>,
    /// What is to be let go, but for what is locked of it.
    undo: Option<Range>,
    /// Somebody has to hear when nothing of this is left to do.
    is_unsettled: bool,
    is_left: bool,
    may_be_free: bool,
    /// A request of the client's own is under way.
    is_busy: bool,
    /// They came into doubt after that was sent.
    is_doubted_since: bool,
    /// From where on those have yet to be found that are had back, or else that
    /// stay when others are undone.
    from: u64,
    is_searching: bool,
    /// The next one of these. The inner `None` is for none.
    found: Option<Option<Span>>,
    not_before: u64,
    pause: u64,
    /// How they are counted: with something to do, ill, and to be had back.
    counted: (bool, bool, bool),
}

/// Memory for locks.
#[derive(Debug, Default)]
pub struct LockRoom(Vec<Locks>);

impl LockRoom {
    /// Room for so many owners at least.
    pub fn new(count: usize) -> Result<LockRoom> {
        let count = count.next_power_of_two().max(16);
        let mut room = Vec::new();
        room.try_reserve_exact(count)?;
        room.resize(count, Locks::FREE);
        Ok(LockRoom(room))
    }
}

#[derive(Debug, Default)]
pub struct Table {
    room: LockRoom,
    count: usize,
    /// Where to look for a free place first, and for something to do.
    next_free: usize,
    next: usize,
    todo: usize,
    ill: usize,
    reclaims: usize,
    /// Whether something was lost since this was last asked.
    has_found: bool,
}

/// The end of a range, which is the largest number for one without an end.
fn end(range: &Range) -> u64 {
    range.start.saturating_add(range.len)
}

/// The bytes from `start` to `end`.
fn between(start: u64, end: u64) -> Range {
    let len = match end {
        u64::MAX => Range::TO_END,
        end => end.saturating_sub(start),
    };
    Range { start, len }
}

impl Locks {
    const FREE: Locks = Locks {
        age: 0,
        is_live: false,
        name: 0,
        open: OpenId::NONE,
        state: None,
        health: Health::Good,
        is_asked: false,
        granted: None,
        undo: None,
        is_unsettled: false,
        is_left: false,
        may_be_free: false,
        is_busy: false,
        is_doubted_since: false,
        from: 0,
        is_searching: false,
        found: None,
        not_before: 0,
        pause: 0,
        counted: (false, false, false),
    };

    /// No caller is about to change them.
    fn is_quiet(&self) -> bool {
        !self.is_asked && self.granted.is_none() && !self.is_busy
    }

    /// Nobody wants them, and the server does not have them.
    fn is_over(&self) -> bool {
        let is_known = self.state.is_some() || self.health == Health::Revoked;
        self.is_left && self.is_quiet() && !is_known
    }

    fn standing(&self) -> Standing {
        let has_said_all = !self.is_unsettled && !self.may_be_free && !self.is_searching;
        let is_idle = self.is_quiet() && self.undo.is_none() && !self.is_left && has_said_all;
        match self.health {
            Health::Good if is_idle => Standing::Settled,
            Health::Lost(true) if is_idle && self.state.is_none() => Standing::Lost,
            _ => Standing::Owes,
        }
    }

    /// Whether they keep the client from going on: somebody would use the file
    /// who has to hear first that they are lost.
    fn is_ill(&self) -> bool {
        !self.is_left && !matches!(self.health, Health::Good | Health::Lost(true))
    }

    /// Whether it matters what else is locked.
    fn searches(&self) -> bool {
        let is_reclaim = self.health == Health::Reclaim && !self.is_left;
        is_reclaim || self.is_undone()
    }

    /// Whether some of them can be let go now.
    fn is_undone(&self) -> bool {
        self.undo.is_some() && self.health == Health::Good && !self.is_left && self.is_quiet()
    }

    fn word(&self, base: Base) -> Option<Word> {
        if self.may_be_free {
            return Some(Word::MayBeFree);
        }
        if self.is_over() {
            return Some(Word::Gone);
        }
        let is_settled = self.is_quiet() && self.undo.is_none();
        if self.is_unsettled && is_settled {
            return Some(Word::Settled);
        }
        if self.granted.is_some() || self.is_left {
            return None;
        }
        if self.health == Health::Lost(false) {
            return Some(Word::Lost);
        }
        let is_waiting = self.is_searching || self.found.is_some() || self.is_busy;
        let is_meant = self.searches() && base == Base::There;
        (is_meant && !is_waiting).then_some(Word::Find { from: self.from })
    }

    fn work(&self, base: Base) -> Option<LockWork> {
        // What a caller asks for may wait until these are in order.
        if self.is_busy || self.granted.is_some() {
            return None;
        }
        let leaves = self.state.is_some() && !self.is_asked;
        match self.health {
            Health::Revoked => Some(LockWork::Free),
            _ if self.is_left => leaves.then_some(LockWork::Leave),
            Health::Lost(_) => leaves.then_some(LockWork::Leave),
            Health::Doubt => Some(LockWork::Test),
            Health::Reclaim if base == Base::There => self.found.flatten().map(LockWork::Reclaim),
            Health::Reclaim => None,
            Health::Good => {
                let undo = self.undo.filter(|_| self.is_undone())?;
                let until = match self.found? {
                    Some(span) => span.range.start.min(end(&undo)),
                    None => end(&undo),
                };
                Some(LockWork::Unlock(between(undo.start, until)))
            }
        }
    }

    /// Follows what is known of the open and of what is locked, as long as that
    /// asks for no request.
    fn settle(&mut self, base: Base) {
        if self.health == Health::Reclaim && base == Base::Gone {
            self.lose();
        }
        if self.health == Health::Doubt && self.state.is_none() {
            // The server had none.
            self.health = Health::Good;
        }
        if self.health == Health::Reclaim && self.found == Some(None) {
            self.health = Health::Good;
            self.begin_search(0);
        }
        if let Some((undo, found)) = self.undo.zip(self.found).filter(|_| self.is_undone()) {
            // What is locked at its start stays.
            if let Some(span) = found.filter(|span| span.range.start <= undo.start) {
                self.undo = rest(&undo, end(&span.range));
                self.begin_search(end(&span.range));
            }
        }
        let has_none = self.state.is_none() && self.health == Health::Good && self.is_quiet();
        if self.is_left || has_none || matches!(self.health, Health::Lost(_)) {
            self.undo = None;
        }
    }

    fn begin_search(&mut self, from: u64) {
        (self.from, self.found) = (from, None);
    }

    /// What is locked has changed, and some of what is behind `start` is to be
    /// let go. While locks are had back, that comes later: those between the
    /// last one that is there and `start` are still to come.
    fn search_anew(&mut self, start: u64) {
        let from = match self.health {
            Health::Reclaim => self.from,
            _ => start,
        };
        self.begin_search(from);
    }

    fn lose(&mut self) {
        self.health = Health::Lost(false);
        self.undo = None;
    }

    /// The server may be asked again after a while.
    fn postpone(&mut self, now: u64) {
        self.pause = next_pause(self.pause);
        self.not_before = now.saturating_add(self.pause);
    }
}

/// What of `range` is behind `start`.
fn rest(range: &Range, start: u64) -> Option<Range> {
    (start < end(range)).then(|| between(start.max(range.start), end(range)))
}

impl Table {
    pub fn left(&self) -> usize {
        self.room.0.len() - self.count
    }

    /// How large a [`LockRoom`] has to be so that there is place for more.
    pub fn room_wanted(&self) -> usize {
        self.room.0.len() + 1
    }

    /// Moves to `room` if it is larger. Returns the one that is not in use any
    /// more.
    pub fn grow(&mut self, mut room: LockRoom) -> LockRoom {
        let old = self.room.0.len();
        if room.0.len() <= old {
            return room;
        }
        room.0[..old].copy_from_slice(&self.room.0);
        self.next_free = old;
        core::mem::replace(&mut self.room, room)
    }

    /// A place for the locks of one owner on an open file. The server knows the
    /// owner by `name`, which no other has. `None` if there is no room.
    pub fn insert(&mut self, open: OpenId, name: u64) -> Option<LockId> {
        let size = self.room.0.len();
        let mut places = (0..size).map(|at| (self.next_free + at) % size);
        let index = places.find(|&index| !self.room.0[index].is_live)?;
        self.next_free = index + 1;
        let locks = &mut self.room.0[index];
        *locks = Locks {
            age: locks.age.wrapping_add(1),
            is_live: true,
            name,
            open,
            ..Locks::FREE
        };
        self.count += 1;
        Some(LockId {
            index: index as u32,
            age: locks.age,
        })
    }

    /// Whether another client could go on with them.
    pub fn standing(&self) -> Standing {
        let all = self.room.0.iter().filter(|locks| locks.is_live);
        let worst = all.map(Locks::standing).max();
        worst.unwrap_or(Standing::Settled)
    }

    /// The first of them at the place `from` or behind it.
    pub fn next_known(&self, from: u32) -> Option<(LockId, KnownLocks)> {
        let mut all = self.room.0.iter().skip(from as usize).zip(from..);
        let (locks, index) = all.find(|(locks, _)| locks.is_live)?;
        let id = LockId {
            index,
            age: locks.age,
        };
        let known = KnownLocks {
            name: locks.name,
            open: locks.open,
            state: locks.state,
        };
        Some((id, known))
    }

    /// Goes on with those of one owner. `None` if there is no room.
    pub fn go_on(&mut self, known: &KnownLocks) -> Option<LockId> {
        let id = self.insert(known.open, known.name)?;
        self.change(id, |locks| locks.state = known.state)?;
        Some(id)
    }

    fn get(&mut self, id: LockId) -> Option<&mut Locks> {
        let locks = self.room.0.get_mut(id.index as usize)?;
        (locks.is_live && locks.age == id.age).then_some(locks)
    }

    /// Changes one and counts it anew.
    fn change<T>(&mut self, id: LockId, change: impl FnOnce(&mut Locks) -> T) -> Option<T> {
        let locks = self.get(id)?;
        let result = change(locks);
        self.touch(id.index as usize);
        Some(result)
    }

    fn touch(&mut self, index: usize) {
        let locks = &mut self.room.0[index];
        let has_work = [Base::There, Base::Gone].into_iter().any(|base| {
            let mut then = *locks;
            then.settle(base);
            then.health != locks.health
                || then.undo != locks.undo
                || then.word(base).is_some()
                || then.work(base).is_some()
        });
        let is_reclaim = locks.health == Health::Reclaim && !locks.is_left;
        let counts = match locks.is_live {
            true => (has_work, locks.is_ill(), is_reclaim),
            false => (false, false, false),
        };
        let was = core::mem::replace(&mut locks.counted, counts);
        for (count, is, was) in [
            (&mut self.todo, counts.0, was.0),
            (&mut self.ill, counts.1, was.1),
            (&mut self.reclaims, counts.2, was.2),
        ] {
            *count = *count + usize::from(is) - usize::from(was);
        }
    }

    /// Whether some of them have to be put right before the client goes on.
    pub fn are_ill(&self) -> bool {
        self.ill > 0
    }

    pub fn are_reclaimed(&self) -> bool {
        self.reclaims == 0
    }

    pub fn take_found(&mut self) -> bool {
        core::mem::take(&mut self.has_found)
    }

    /// Whether the server has something yet to be let go.
    pub fn owes(&self, id: LockId) -> bool {
        let locks = self.room.0.get(id.index as usize);
        let locks = locks.filter(|locks| locks.is_live && locks.age == id.age);
        locks.is_some_and(|locks| locks.is_unsettled || locks.is_left)
    }

    /// What names them in a request that takes another lock. `None` if they are
    /// lost.
    pub fn state(&self, id: LockId) -> Option<(OpenId, u64, Option<StateId>)> {
        let locks = self.room.0.get(id.index as usize)?;
        let is_it = locks.is_live && locks.age == id.age;
        let is_lost = matches!(locks.health, Health::Lost(_) | Health::Revoked);
        (is_it && !is_lost).then_some((locks.open, locks.name, locks.state))
    }

    /// The server did not know `state`, with which somebody used them.
    pub fn doubt(&mut self, id: LockId, state: StateId) {
        self.change(id, |locks| {
            if locks.state.is_some_and(|own| own.other == state.other) {
                locks.is_doubted_since = true;
                if locks.health == Health::Good {
                    locks.health = Health::Doubt;
                }
            }
        });
    }

    /// A request of a caller begins.
    pub fn asked(&mut self, locking: &Locking) {
        self.change(locking.id, |locks| locks.is_asked = true);
    }

    /// It is over, with nothing to show for it.
    pub fn unasked(&mut self, locking: &Locking) {
        self.change(locking.id, |locks| locks.is_asked = false);
    }

    /// Who asked is gone, and the request is under way.
    pub fn given_up(&mut self, locking: &Locking) {
        self.change(locking.id, |locks| locks.is_unsettled = true);
    }

    /// The server took the lock that was asked for. `is_wanted` is whether the
    /// caller is still there, who then says what becomes of it.
    pub fn granted(&mut self, locking: &Locking, state: StateId, is_wanted: bool) {
        self.change(locking.id, |locks| {
            locks.state = Some(state);
            match is_wanted {
                true => locks.granted = Some(locking.range),
                false => locks.undo_with(locking.range),
            }
        });
    }

    /// Something may have been lost since a request was sent that now has an
    /// answer.
    pub fn doubt_grant(&mut self, locking: &Locking) {
        self.change(locking.id, |locks| {
            if locks.health == Health::Good {
                locks.health = Health::Doubt;
            }
        });
    }

    /// The caller has noted what it was granted, or does not want it.
    pub fn finish(&mut self, id: LockId, is_kept: bool) {
        self.change(id, |locks| {
            if let Some(range) = locks.granted.take().filter(|_| !is_kept) {
                locks.undo_with(range);
                locks.is_unsettled = true;
            }
            if let Some(undo) = locks.undo {
                // It may be locked again.
                locks.search_anew(undo.start);
            }
        });
    }

    /// The owner has let go of `range`.
    pub fn unlock(&mut self, id: LockId, range: Range) {
        self.change(id, |locks| {
            locks.undo_with(range);
            locks.is_unsettled = true;
        });
    }

    /// Nobody wants any of them.
    pub fn leave(&mut self, id: LockId) {
        self.change(id, |locks| {
            locks.is_left = true;
            locks.not_before = 0;
        });
    }

    /// Nothing was locked when they were lost.
    pub fn renew(&mut self, id: LockId) {
        self.change(id, |locks| {
            if matches!(locks.health, Health::Lost(_)) {
                locks.health = Health::Good;
            }
        });
    }

    /// The owner says what is locked from the byte on that it was asked for.
    pub fn found(&mut self, id: LockId, span: Option<Span>) {
        self.change(id, |locks| {
            if core::mem::take(&mut locks.is_searching) {
                locks.found = Some(span);
            }
        });
    }

    /// The server calls: a lock that `name` waits for may be free.
    pub fn may_be_free(&mut self, name: &[u8]) {
        let named = |locks: &Locks| locks.is_live && locks.name.to_be_bytes() == *name;
        if let Some(index) = self.room.0.iter().position(named) {
            self.room.0[index].may_be_free = true;
            self.touch(index);
        }
    }

    /// The server lost some of them, or all. `may_reclaim` is whether the
    /// client may have back all that it had for certain.
    pub fn lose(&mut self, may_reclaim: Option<bool>) {
        for index in 0..self.room.0.len() {
            let locks = &mut self.room.0[index];
            if !locks.is_live {
                continue;
            }
            locks.is_doubted_since = true;
            locks.not_before = 0;
            match (may_reclaim, locks.health) {
                (None, Health::Good) => locks.health = Health::Doubt,
                (None, _) => {}
                (Some(may_reclaim), health) => {
                    match health {
                        Health::Lost(_) => {}
                        Health::Good | Health::Reclaim if may_reclaim => {
                            locks.health = Health::Reclaim;
                        }
                        _ => locks.lose(),
                    }
                    (locks.state, locks.undo) = (None, None);
                    // Whoever looks for one now says it too early.
                    locks.is_searching = false;
                    locks.begin_search(0);
                }
            }
            self.touch(index);
        }
    }

    /// The requests that were on their way are gone with their session.
    pub fn forget_requests(&mut self) {
        for index in 0..self.room.0.len() {
            if core::mem::take(&mut self.room.0[index].is_busy) {
                self.touch(index);
            }
        }
    }

    pub fn release(&mut self, task: &LockTask) {
        self.change(task.id, |locks| locks.is_busy = false);
    }

    /// The next one with something to say, or to do.
    fn next_of<T>(
        &mut self,
        base: impl Fn(OpenId) -> Base,
        mut what: impl FnMut(&mut Locks, Base) -> Option<T>,
    ) -> Option<(usize, T)> {
        let size = self.room.0.len();
        let mut left = self.todo;
        for at in 0..size {
            if left == 0 {
                break;
            }
            let index = (self.next + at) % size;
            let locks = &mut self.room.0[index];
            if !locks.counted.0 {
                continue;
            }
            left -= 1;
            let base = base(locks.open);
            locks.settle(base);
            let result = what(locks, base);
            if result.is_none() {
                self.touch(index);
                continue;
            }
            self.next = index;
            return result.map(|result| (index, result));
        }
        None
    }

    fn id(&self, index: usize) -> LockId {
        LockId {
            index: index as u32,
            age: self.room.0[index].age,
        }
    }

    /// What the owner has to hear next, with the name of whose locks it is
    /// about. After [`Word::Gone`] they have no place here any more, and the
    /// open that they were of is returned.
    pub fn next_word(
        &mut self,
        base: impl Fn(OpenId) -> Base,
    ) -> Option<(LockId, u64, Word, OpenId)> {
        let (index, word) = self.next_of(base, |locks, base| locks.word(base))?;
        let id = self.id(index);
        let locks = &mut self.room.0[index];
        match word {
            Word::Find { .. } => locks.is_searching = true,
            Word::Lost => locks.health = Health::Lost(true),
            Word::Settled => locks.is_unsettled = false,
            Word::MayBeFree => locks.may_be_free = false,
            Word::Gone => {
                locks.is_live = false;
                self.count -= 1;
            }
        }
        let (name, open) = (locks.name, locks.open);
        self.touch(index);
        Some((id, name, word, open))
    }

    /// The next thing to do, which is on its way from here on.
    pub fn next_task(&mut self, now: u64, base: impl Fn(OpenId) -> Base) -> Option<LockTask> {
        let due = |locks: &mut Locks, base| locks.work(base).filter(|_| locks.not_before <= now);
        let (index, work) = self.next_of(base, due)?;
        let id = self.id(index);
        let locks = &mut self.room.0[index];
        (locks.is_busy, locks.is_doubted_since) = (true, false);
        let task = LockTask {
            id,
            open: locks.open,
            work,
            state: locks.state,
            name: locks.name,
        };
        self.touch(index);
        Some(task)
    }

    /// When the next thing may be done that has to wait for a while.
    pub fn next_time(&self, base: impl Fn(OpenId) -> Base) -> Option<u64> {
        if self.todo == 0 {
            return None;
        }
        let todo = self.room.0.iter().filter(|locks| locks.counted.0);
        let due = todo.filter(|locks| locks.work(base(locks.open)).is_some());
        due.map(|locks| locks.not_before).min()
    }

    /// What came of a task. The state is that of a lock that was had back.
    pub fn done(&mut self, now: u64, task: &LockTask, answer: Answer<Option<StateId>>) {
        let has_found = self.change(task.id, |locks| {
            locks.is_busy = false;
            let status = match answer {
                Ok(_) => Status::OK,
                Err(Failure::Status(status)) => status,
                // The client does not know. Asking again tells.
                Err(Failure::Error(_)) => Status::DELAY,
            };
            if matches!(status, Status::DELAY | Status::GRACE) {
                locks.postpone(now);
                return false;
            }
            (locks.pause, locks.not_before) = (0, 0);
            locks.done(task, status, answer.ok().flatten())
        });
        self.has_found |= has_found.unwrap_or(false);
    }
}

impl Locks {
    /// Undoes `range` too. If that takes more than one request, all from the
    /// first to the last goes that is not locked.
    fn undo_with(&mut self, range: Range) {
        let (mut start, mut until) = (range.start, end(&range));
        if let Some(undo) = &self.undo {
            (start, until) = (start.min(undo.start), until.max(end(undo)));
        }
        self.undo = Some(between(start, until));
        self.is_searching = false;
        self.search_anew(start);
    }

    /// Returns whether something was found out that the server said before.
    fn done(&mut self, task: &LockTask, status: Status, state: Option<StateId>) -> bool {
        match task.work {
            LockWork::Test => {
                self.health = match status {
                    Status::OK if self.is_doubted_since => Health::Doubt,
                    Status::OK => Health::Good,
                    // The server has forgotten all about them.
                    Status::BAD_STATEID | Status::STALE_STATEID => {
                        self.state = None;
                        Health::Lost(false)
                    }
                    _ => Health::Revoked,
                };
                status != Status::OK
            }
            // The server has them after all.
            LockWork::Free if status == Status::LOCKS_HELD => {
                self.health = Health::Doubt;
                false
            }
            LockWork::Free => {
                self.state = None;
                self.lose();
                true
            }
            LockWork::Reclaim(span) => {
                if status == Status::OK {
                    self.state = state.or(self.state);
                    self.begin_search(end(&span.range));
                } else {
                    // It is too late for that, the server does not believe it,
                    // or somebody else has it.
                    self.lose();
                }
                false
            }
            LockWork::Leave => {
                match status.has_revoked_state() {
                    // The server keeps one that it took away until it is freed.
                    true => self.health = Health::Revoked,
                    false => self.state = None,
                }
                status.has_revoked_state()
            }
            LockWork::Unlock(range) => {
                if status.has_lost_state() {
                    self.health = Health::Doubt;
                } else {
                    self.undo = self.undo.and_then(|undo| rest(&undo, end(&range)));
                    self.begin_search(end(&range));
                }
                false
            }
        }
    }
}

/// Who takes a lock, whose locks have the name `state` if they have one.
pub fn locker(open: StateId, name: &[u8], state: Option<StateId>) -> Locker<'_> {
    match state {
        Some(state) => Locker::Known(state.latest()),
        None => Locker::New {
            open: open.latest(),
            owner: name,
        },
    }
}
