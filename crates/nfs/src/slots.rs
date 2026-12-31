//! The slots of a session (RFC 8881, section 2.10.6). Each carries one request
//! at a time, with a number that goes up by one from request to request. By it
//! the server knows a request that it has carried out already, and sends the
//! reply again instead of doing it twice.
//!
//! A request is sent again only over another connection, and with the same
//! number. Until its reply is there, whether anybody waits for it or not, the
//! client does not know which number the server expects next, and nobody else
//! gets the slot.

use alloc::vec::Vec;

use crate::{
    answer::Sequenced,
    next_pause,
    ops::{SessionId, Turn},
    status::Status,
    Result,
};

/// How many slots a client has at most.
pub const MOST: usize = 64;
/// How many bits of the number of a call say which slot it is in.
const SLOT_BITS: u32 = 8;

/// Who waits for the reply to a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder<T> {
    Caller,
    /// Nobody any more.
    Nobody,
    /// The client itself, for this.
    Own(T),
}

/// Where a request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    /// It has to be sent, over a connection that has not carried it.
    Here { not_before: u64 },
    /// On its way, since then.
    Sent(u64),
}

/// A request in a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<T> {
    pub holder: Holder<T>,
    /// It has to come to its end without its caller, as it makes, changes or
    /// ends something that the server keeps for the client.
    pub changes_state: bool,
    /// Nothing is lost without the reply but what its caller wants to know.
    pub only_reads: bool,
    /// How long its caller waits for a server that is away.
    pub limit: Option<Limit>,
    /// The last one after the server said "not now".
    pause: u64,
    /// The number of the call as it was sent last.
    xid: u32,
    place: Place,
}

/// A caller looks at the server again and again after the same time, and gives
/// up if that is away then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    pub every: u64,
    /// When it looks next.
    pub next: u64,
    /// It has looked before, and the server was there.
    pub is_overdue: bool,
}

/// What has to be sent for a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sort {
    /// The request itself.
    Whole,
    /// SEQUENCE alone. The request is one of which nobody wants the result, and
    /// carrying it out this late could undo what came after it. Whether the
    /// server saw it or sees this, its number is used up.
    Number,
}

/// A request goes out like this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sending {
    pub slot: u32,
    pub xid: u32,
    /// `None` for one outside the session.
    pub turn: Option<Turn>,
}

#[derive(Clone, Copy, Debug)]
struct Slot<T> {
    /// That of its request, or of its next one.
    sequence: u32,
    entry: Option<Entry<T>>,
}

/// All that is looked at with every request is outside of the slots, with a bit
/// for each.
#[derive(Debug)]
pub struct Slots<T> {
    slots: Vec<Slot<T>>,
    /// How many the session has.
    count: usize,
    /// How many of them the server wants to see used. One at least.
    limit: usize,
    /// Goes up with each call.
    calls: u32,
    /// Those with a request, and among them those of the client itself and
    /// those whose request has to be sent.
    used: u64,
    own: u64,
    unsent: u64,
    /// No caller looks at the server before.
    next_look: u64,
}

/// The slots of a session without any requests, as another client can go on
/// with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownSlots {
    /// The number of the next request in each, zeros behind those that there
    /// are.
    pub sequences: [u32; MOST],
    pub count: u32,
    /// How many of them the server wants to see used.
    pub limit: u32,
    /// How many calls there were, in the session or not.
    pub calls: u32,
}

fn bit(slot: u32) -> u64 {
    1 << slot
}

/// Those of the first `count` slots.
fn first(count: usize) -> u64 {
    match count {
        MOST.. => u64::MAX,
        count => (1 << count) - 1,
    }
}

/// The slots in `mask`, the lowest first.
pub fn each(mut mask: u64) -> impl Iterator<Item = u32> {
    core::iter::from_fn(move || {
        let slot = (mask != 0).then(|| mask.trailing_zeros())?;
        mask &= mask - 1;
        Some(slot)
    })
}

impl<T: Copy> Slots<T> {
    pub fn new() -> Result<Slots<T>> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(MOST)?;
        let slot = Slot {
            sequence: 1,
            entry: None,
        };
        slots.resize(MOST, slot);
        Ok(Slots {
            slots,
            count: 0,
            limit: 0,
            calls: 0,
            used: 0,
            own: 0,
            unsent: 0,
            next_look: u64::MAX,
        })
    }

    pub fn known(&self) -> KnownSlots {
        let mut sequences = [0; MOST];
        let slots = self.slots.iter().take(self.count);
        for (sequence, slot) in sequences.iter_mut().zip(slots) {
            *sequence = slot.sequence;
        }
        KnownSlots {
            sequences,
            count: self.count as u32,
            limit: self.limit as u32,
            calls: self.calls,
        }
    }

    pub fn go_on(known: &KnownSlots) -> Result<Slots<T>> {
        let mut slots = Slots::new()?;
        slots.open(known.count);
        slots.limit = (known.limit as usize).clamp(1, slots.count.max(1));
        slots.calls = known.calls;
        let own = slots.slots.iter_mut().take(slots.count);
        for (slot, sequence) in own.zip(known.sequences) {
            slot.sequence = sequence;
        }
        Ok(slots)
    }

    /// Begins a session with `count` slots. Requests that are still in slots
    /// are new ones there, and those that have no slot any more are dropped.
    pub fn open(&mut self, count: u32) {
        self.count = MOST.min(count as usize);
        self.limit = self.count;
        for slot in each(self.used & !first(self.count)) {
            self.free(slot, false);
        }
        self.slots.iter_mut().for_each(|slot| slot.sequence = 1);
    }

    /// Takes the lowest free slot for a request. The first one is for the
    /// client itself, which can go on when all others wait for it to. In a
    /// session of a single slot all share it.
    pub fn take(&mut self, entry: Entry<T>) -> Option<u32> {
        let is_own = matches!(entry.holder, Holder::Own(_));
        let lowest = usize::from(!is_own && self.count > 1);
        let most = self.limit.max(lowest + 1).min(self.count);
        let free = first(most) & !first(lowest) & !self.used;
        let slot = each(free).next()?;
        self.used |= bit(slot);
        self.unsent |= bit(slot);
        if is_own {
            self.own |= bit(slot);
        }
        if let Some(limit) = entry.limit {
            self.next_look = self.next_look.min(limit.next);
        }
        self.slots[slot as usize].entry = Some(entry);
        Some(slot)
    }

    pub fn entry(&self, slot: u32) -> Option<&Entry<T>> {
        self.slots.get(slot as usize)?.entry.as_ref()
    }

    pub fn entries(&self) -> impl Iterator<Item = (u32, &Entry<T>)> {
        each(self.used).filter_map(|slot| Some((slot, self.entry(slot)?)))
    }

    /// The requests of the client itself.
    pub fn own(&self) -> impl Iterator<Item = &Entry<T>> {
        each(self.own).filter_map(|slot| self.entry(slot))
    }

    pub fn is_idle(&self) -> bool {
        self.used == 0
    }

    /// The number of the next call that is in `slot`, or in none.
    pub fn call(&mut self, slot: Option<u32>) -> u32 {
        self.calls = self.calls.wrapping_add(1);
        self.calls << SLOT_BITS | slot.unwrap_or((1 << SLOT_BITS) - 1)
    }

    /// The slot of the request that went out last as the call `xid`.
    pub fn find(&self, xid: u32) -> Option<u32> {
        let slot = xid & ((1 << SLOT_BITS) - 1);
        let entry = self.entry(slot)?;
        (entry.xid == xid && matches!(entry.place, Place::Sent(_))).then_some(slot)
    }

    /// Sends the request in `slot`.
    pub fn send(&mut self, slot: u32, session: SessionId, now: u64) -> Option<Sending> {
        let xid = self.call(Some(slot));
        let highest = self.used.checked_ilog2()?;
        let place = self.slots.get_mut(slot as usize)?;
        let entry = place.entry.as_mut()?;
        (entry.xid, entry.place) = (xid, Place::Sent(now));
        self.unsent &= !bit(slot);
        let turn = Turn {
            session,
            sequence: place.sequence,
            slot,
            highest,
        };
        Some(Sending {
            slot,
            xid,
            turn: Some(turn),
        })
    }

    /// The next slot whose request has to be sent.
    ///
    /// Only the client's own ones count if `only_own`, and whatever is in the
    /// first slot, without which the client could not go on.
    pub fn next_unsent(&self, now: u64, only_own: bool) -> Option<(u32, Sort)> {
        let mut unsent = self.unsent(only_own);
        let (slot, entry, _) = unsent.find(|&(.., time)| time <= now)?;
        Some((slot, entry.sort()))
    }

    /// Whether there is a slot for the client itself.
    pub fn has_own(&self) -> bool {
        first(self.limit.max(1).min(self.count)) & !self.used != 0
    }

    /// Whether an answer is that to the request in `slot`.
    pub fn is_answer(&self, slot: u32, answer: &Sequenced, session: Option<SessionId>) -> bool {
        let sequence = self.slots.get(slot as usize).map(|slot| slot.sequence);
        session == Some(answer.session) && answer.slot == slot && sequence == Some(answer.sequence)
    }

    /// Has the request in `slot` sent again.
    pub fn put_back(&mut self, slot: u32, not_before: u64) {
        if let Some(entry) = self.entry_mut(slot) {
            entry.place = Place::Here { not_before };
            self.unsent |= bit(slot);
        }
    }

    /// Has the request in `slot` sent again after a while, as its reply said
    /// that the server did not take it now.
    pub fn postpone(&mut self, slot: u32, now: u64) {
        if let Some(entry) = self.entry_mut(slot) {
            entry.pause = next_pause(entry.pause);
            let not_before = now.saturating_add(entry.pause);
            self.put_back(slot, not_before);
        }
    }

    /// Has the request in `slot` carried out once more after a while, under its
    /// next number.
    pub fn repeat(&mut self, slot: u32, now: u64) {
        self.number_anew(slot);
        self.postpone(slot, now);
    }

    /// The same at once.
    pub fn repeat_now(&mut self, slot: u32) {
        self.number_anew(slot);
        self.put_back(slot, 0);
    }

    fn number_anew(&mut self, slot: u32) {
        if let Some(slot) = self.slots.get_mut(slot as usize) {
            slot.sequence = slot.sequence.wrapping_add(1);
        }
    }

    /// The connection is gone, and what it carried has to be sent again. Callers
    /// that waited for longer than they do for a server that is away look once
    /// more at `last_look`.
    pub fn disconnect(&mut self, last_look: u64) {
        for slot in each(self.used & !self.unsent) {
            self.put_back(slot, 0);
        }
        for slot in each(self.used & !self.own) {
            let limit = self.entry_mut(slot).and_then(|entry| entry.limit.as_mut());
            if let Some(limit) = limit.filter(|limit| limit.is_overdue) {
                limit.next = limit.next.min(last_look);
                self.next_look = self.next_look.min(last_look);
            }
        }
    }

    /// Nobody waits any more for the reply to the request in `slot`.
    pub fn give_up(&mut self, slot: u32) {
        let entry = self.entry_mut(slot);
        if let Some(entry) = entry.filter(|entry| matches!(entry.holder, Holder::Caller)) {
            entry.holder = Holder::Nobody;
        }
    }

    /// Gives up for the next caller that has waited for long enough, and returns
    /// its slot. `is_away` is whether the server is.
    pub fn expire(&mut self, now: u64, is_away: bool) -> Option<u32> {
        if now < self.next_look {
            return None;
        }
        let mut next_look = u64::MAX;
        for slot in each(self.used & !self.own) {
            let Some(entry) = self.entry_mut(slot) else {
                continue;
            };
            let is_caller = matches!(entry.holder, Holder::Caller);
            let Some(limit) = entry.limit.as_mut().filter(|_| is_caller) else {
                continue;
            };
            if limit.next <= now {
                if is_away {
                    entry.holder = Holder::Nobody;
                    return Some(slot);
                }
                let every = limit.every.max(1);
                let missed = (now - limit.next) / every;
                limit.next = limit.next.saturating_add(every.saturating_mul(missed + 1));
                limit.is_overdue = true;
            }
            next_look = next_look.min(limit.next);
        }
        self.next_look = next_look;
        None
    }

    /// When to call [`expire`](Self::expire) again. It may be too early.
    pub fn next_expiry(&self) -> Option<u64> {
        (self.next_look != u64::MAX).then_some(self.next_look)
    }

    /// Frees a slot. `is_used` is whether the server took its number.
    pub fn free(&mut self, slot: u32, is_used: bool) -> Option<Entry<T>> {
        let mask = !bit(slot);
        let slot = self.slots.get_mut(slot as usize)?;
        let entry = slot.entry.take()?;
        self.used &= mask;
        self.own &= mask;
        self.unsent &= mask;
        slot.sequence = slot.sequence.wrapping_add(is_used.into());
        Some(entry)
    }

    /// Follows what the server says of its slots: the highest that it takes
    /// and the highest that it wants.
    pub fn adjust(&mut self, highest: u32, target: u32) {
        let most = highest.min(target).saturating_add(1) as usize;
        self.limit = most.min(self.count);
    }

    /// The server does not have `slot` any more, nor those behind it. Returns
    /// whether there are any left.
    pub fn retire(&mut self, slot: u32) -> bool {
        self.count = self.count.min(slot as usize);
        self.limit = self.limit.min(self.count);
        self.count > 0
    }

    /// When the first of the requests that are to be sent may be.
    pub fn next_send(&self, only_own: bool) -> Option<u64> {
        self.unsent(only_own).map(|(.., time)| time).min()
    }

    /// The requests that are to be sent, and when each may be.
    fn unsent(&self, only_own: bool) -> impl Iterator<Item = (u32, &Entry<T>, u64)> {
        let these = match only_own {
            true => self.own | bit(0),
            false => u64::MAX,
        };
        each(self.unsent & these).filter_map(|slot| {
            let entry = self.entry(slot)?;
            match entry.place {
                Place::Here { not_before } => Some((slot, entry, not_before)),
                Place::Sent(_) => None,
            }
        })
    }

    fn entry_mut(&mut self, slot: u32) -> Option<&mut Entry<T>> {
        self.slots.get_mut(slot as usize)?.entry.as_mut()
    }
}

impl<T> Entry<T> {
    pub fn new(holder: Holder<T>, changes_state: bool) -> Entry<T> {
        Entry {
            holder,
            changes_state,
            only_reads: false,
            limit: None,
            pause: 0,
            xid: 0,
            place: Place::Here { not_before: 0 },
        }
    }

    /// When it was sent, if it is on its way.
    pub fn sent(&self) -> Option<u64> {
        match self.place {
            Place::Sent(at) => Some(at),
            Place::Here { .. } => None,
        }
    }

    /// What has to be sent for it, if anything.
    pub fn sort(&self) -> Sort {
        match self.holder {
            Holder::Nobody if !self.changes_state => Sort::Number,
            _ => Sort::Whole,
        }
    }
}

/// What a server's answer to SEQUENCE means for the request behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// It was carried out, up to its first failure.
    Done,
    /// The server will not carry it out, for this reason.
    Refused(Status),
    /// It may be sent again as it is, after a while.
    Later,
    /// The connection does not belong to the session.
    Unbound,
    /// It was carried out, and what came of it is gone.
    Forgotten,
    /// The server does not have the slot any more.
    NoSlot,
    /// The session is over.
    NoSession,
}

impl Verdict {
    /// `sort` is what was sent.
    pub fn of(status: Status, sort: Sort) -> Verdict {
        match status {
            Status::OK => Verdict::Done,
            // It has another request with this number. That is the one whose
            // fate was asked for.
            Status::SEQ_FALSE_RETRY | Status::RETRY_UNCACHED_REP if sort == Sort::Number => {
                Verdict::Done
            }
            Status::RETRY_UNCACHED_REP => Verdict::Forgotten,
            Status::DELAY => Verdict::Later,
            Status::CONN_NOT_BOUND_TO_SESSION => Verdict::Unbound,
            Status::BADSLOT | Status::BAD_HIGH_SLOT => Verdict::NoSlot,
            // After the last two the numbers of one side are wrong, and only a
            // new session has right ones. EXPIRED is no answer to SEQUENCE in
            // RFC 8881. Linux's server gives it for a client that it is about
            // to forget, once the requests of that client have ended.
            Status::BADSESSION
            | Status::DEADSESSION
            | Status::EXPIRED
            | Status::SEQ_MISORDERED
            | Status::SEQ_FALSE_RETRY => Verdict::NoSession,
            status => Verdict::Refused(status),
        }
    }
}
