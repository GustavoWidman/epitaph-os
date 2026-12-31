//! What a client goes through with its server: it introduces itself, opens a
//! session, sends requests in it, keeps its lease, and after a broken
//! connection or a restart of either comes back to where it was (RFC 8881,
//! section 8.4).
//!
//! A [`Client`] waits for nothing and sends nothing. It is told what happened
//! and when, and [`poll`](Client::poll) says what to do next, until there is
//! nothing. All of it is done under one lock of its owner's, so none of it
//! takes memory or gives any back; what has to be sent is put together outside,
//! from a copy of what it is about.
//!
//! Callers get a slot for each request with [`begin`](Client::begin), keep the
//! request until [`received`](Client::received) or `poll` names the slot, and
//! may go away before that after [`give_up`](Client::give_up).
//!
//! A reply may take any time. As long as the connection stands the server is
//! there and slow, and a request that it has is not worth another connection.
//! Whether one is dead is for TCP to find out, with probes if nothing is on its
//! way, as the client may have nothing to send.

use alloc::vec::Vec;

use crate::{
    answer::{lost, Answer, Answers, Locked, Opened, Session},
    attr::{Attribute, Bitmap},
    callback::{self, BackChannel, Callback, Demand},
    handle::{Handle, StateId},
    hash,
    locks::{self, LockId, LockRoom, LockTask, LockWork, Locking, Span, Word},
    next_pause,
    opens::{Loss, OpenId, Openings, Opens, Room, Task, Work},
    ops::{
        exchange, session, share, Channel, Claim, ClientOwner, Compound, Open, Operation, Range,
        Request, SessionId, Taking,
    },
    rpc::{Credential, Message, Refusal},
    slots::{self, Entry, Holder, Limit, Sending, Slots, Sort, Verdict},
    status::{Failure, Status},
    xdr::Reader,
    Error, Result,
};

mod onward;

pub use onward::{Known, KnownSession, Standing};

/// In nanoseconds, as all times here. Since when they count does not matter.
const SECOND: u64 = 1_000_000_000;
/// How long the client waits before it connects once more after it failed. It
/// doubles from the first to the second.
const FIRST_RETRY: u64 = SECOND / 4;
const LAST_RETRY: u64 = 4 * SECOND;
/// How long a caller that has waited for longer than its limit already waits for
/// another connection once the one that it had is gone.
pub const LAST_TRY: u64 = 2 * SECOND;
/// Until the server has said how long its lease is. The least that servers
/// have.
const FIRST_LEASE: u64 = 10 * SECOND;

/// How the connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    /// The client connects again then.
    Down {
        not_before: u64,
    },
    Connecting,
    Up,
}

/// What a client does for itself in a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Own {
    /// Keeps the lease.
    Renew,
    /// Asks how long the lease is.
    Lease,
    /// Says that it wants nothing more back.
    Complete,
    Open(Task),
    Lock(LockTask),
}

/// What a client does outside of sessions, one thing at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Alone {
    errand: Errand,
    xid: u32,
    /// `None` if it has to be sent.
    sent: Option<u64>,
}

/// A request of the client's own, to be put together with
/// [`request`](Errand::request).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Errand {
    Introduce,
    CreateSession {
        client: u64,
        sequence: u32,
    },
    Bind(SessionId),
    DestroySession(SessionId),
    DestroyClient(u64),
    /// SEQUENCE alone.
    Number,
    Lease,
    Complete,
    /// Something about an open file. It is done in the name of who opened it.
    Open {
        task: Task,
        owner: u64,
        handle: Handle,
    },
    /// The same about locks on one, which has this state.
    Lock {
        task: LockTask,
        owner: u64,
        handle: Handle,
        open: StateId,
    },
}

/// What a client is to its server.
#[derive(Clone, Copy, Debug)]
pub struct Introduction<'a> {
    pub owner: ClientOwner<'a>,
    pub minor: u32,
    /// What it asks for in a session.
    pub channel: Channel,
}

impl Errand {
    /// The owner of the open that it is about.
    pub fn owner(&self) -> Option<u64> {
        match self {
            Errand::Open { owner, .. } | Errand::Lock { owner, .. } => Some(*owner),
            _ => None,
        }
    }

    pub fn request(&self, credential: Credential<'_>, who: &Introduction<'_>) -> Result<Request> {
        let is_alone = matches!(
            self,
            Errand::Introduce
                | Errand::CreateSession { .. }
                | Errand::Bind(_)
                | Errand::DestroySession(_)
                | Errand::DestroyClient(_)
        );
        let mut compound = match is_alone {
            true => Compound::alone(credential, who.minor),
            false => Compound::new(credential, who.minor),
        };
        match self {
            Errand::Introduce => compound.exchange_id(&who.owner, exchange::NO_PNFS),
            Errand::CreateSession { client, sequence } => compound.create_session(
                *client,
                *sequence,
                session::CALLS_BACK,
                [&who.channel, &callback::CHANNEL],
                callback::PROGRAM,
            ),
            Errand::Bind(session) => compound.bind_connection(session, true),
            Errand::DestroySession(session) => compound.destroy_session(session),
            Errand::DestroyClient(client) => compound.destroy_client(*client),
            Errand::Number => {}
            Errand::Lease => {
                compound.put_root();
                compound.attributes(Bitmap::of(&[Attribute::LEASE_TIME]));
            }
            Errand::Complete => compound.reclaim_complete(),
            Errand::Open {
                task,
                owner,
                handle,
            } => task.add(&mut compound, *owner, handle),
            Errand::Lock {
                task, handle, open, ..
            } => task.add(&mut compound, handle, *open),
        }
        compound.finish()
    }
}

impl Task {
    fn add(&self, compound: &mut Compound, owner: u64, handle: &Handle) {
        let state = self.state;
        // These two are not about the current file.
        if !matches!(self.work, Work::Test | Work::Free) {
            compound.put(handle);
        }
        let owner = owner_name(owner);
        let open = |claim| Open {
            access: self.access | share::NO_DELEGATION,
            owner: &owner,
            making: None,
            claim,
        };
        match self.work {
            Work::Reclaim => compound.open(&open(Claim::Previous(None))),
            Work::Reopen => compound.open(&open(Claim::Current)),
            // The server refuses a sequence that is not its last one, and the
            // reply that names that may be on its way.
            Work::Test => compound.test_states(&[state.latest()]),
            Work::Free => compound.free_state(state.latest()),
            Work::Close => compound.close(state),
            Work::Downgrade(access) => compound.downgrade(state, access),
            Work::Return(state) => compound.return_delegation(state),
        }
    }
}

impl LockTask {
    fn add(&self, compound: &mut Compound, handle: &Handle, open: StateId) {
        // Whatever has no name yet the server does not have.
        let state = self.state.unwrap_or(StateId::ANONYMOUS).latest();
        if !matches!(self.work, LockWork::Test | LockWork::Free) {
            compound.put(handle);
        }
        match self.work {
            LockWork::Reclaim(span) => {
                let name = lock_name(self.name);
                let locker = locks::locker(open, &name, self.state);
                compound.lock(span, Taking::Back, locker);
            }
            LockWork::Unlock(range) => compound.unlock(range, state),
            LockWork::Leave => {
                compound.unlock(locks::WHOLE, state);
                compound.free_state(state);
            }
            LockWork::Test => compound.test_states(&[state]),
            LockWork::Free => compound.free_state(state),
        }
    }
}

/// The name of an owner of locks at the server.
pub fn lock_name(name: u64) -> [u8; 8] {
    name.to_be_bytes()
}

/// The name of an owner of opens at the server.
pub fn owner_name(owner: u64) -> [u8; 8] {
    owner.to_be_bytes()
}

/// Something that the owner of the client has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// A box would take memory under the owner's lock.
#[allow(clippy::large_enum_variant)]
pub enum Do {
    /// Connect, and say so with [`Client::connected`] or
    /// [`Client::disconnected`].
    Connect,
    /// Put this together and send it.
    Send(Sending, Errand),
    /// Send the request that is kept for the slot.
    Resend(Sending),
    /// The request that is kept for the slot is over and has no reply. A caller
    /// that still waits for it puts together a new one.
    Return { slot: u32 },
    /// The time of the caller with the request in the slot is over, as if after
    /// [`Client::give_up`]: the request is kept until the slot is named again.
    Expire { slot: u32 },
    /// Something about the locks that have the name.
    Locks { id: LockId, name: u64, word: Word },
    /// All that the server had of this client is gone, after
    /// [`Client::leave`].
    Finished,
}

/// What a request is for.
#[derive(Clone, Copy, Debug)]
pub struct Ask {
    /// See [`Request::changes_state`].
    pub changes_state: bool,
    /// See [`Request::only_reads`].
    pub only_reads: bool,
    /// The caller has an error instead of a reply if the server is
    /// [away](Client::is_away) after this time, or after twice as long and so
    /// on, or if it goes away later for longer than [`LAST_TRY`]. `None` for one
    /// that waits for as long as it takes.
    pub limit: Option<u64>,
    /// If it is an OPEN. Its operations are PUTFH, OPEN and GETFH, and
    /// whatever follows.
    pub opening: Option<Opening>,
    /// If it is a LOCK. Its operations are PUTFH, LOCK, and whatever follows.
    pub locking: Option<Locking>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opening {
    pub owner: u64,
    pub access: u32,
}

/// Whether a request can go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Begun {
    Go(Sending),
    /// Not before the next time that [`Client::is_ready`] or a slot is free.
    Wait,
    /// Not before [`Client::grow`].
    NeedsRoom,
    /// The server does not want this client.
    Failed(Status),
}

/// What a record from the server was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Received {
    /// Nothing for anybody else.
    Nothing,
    /// A call back, for [`callback::read`].
    Call,
    /// The answer to the request in the slot, which is free again. If it opened
    /// a file, the caller has it open. If it took a lock, the caller has to say
    /// what becomes of it, with [`Client::finish_lock`].
    Answer { slot: u32, open: Option<OpenId> },
    /// The request in the slot was not carried out, and never will be.
    Refused { slot: u32, status: Status },
    /// What the server did with the request cannot be known any more. A caller
    /// that waits puts together a new one.
    Again { slot: u32 },
}

/// What the server calls the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Id {
    client: u64,
    /// For the next session.
    sequence: u32,
    /// Stands for the names within which state means something.
    scope: u64,
}

/// A slot that is over for its caller, or not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Kept {
    opening: Option<Opening>,
    locking: Option<Locking>,
    /// That of the opening, if it is one.
    number: u64,
    /// It was sent before, in an earlier session or with a reply that nobody
    /// has any more, and may have been carried out then.
    is_unsure: bool,
    /// The server took something away while this was under way, maybe also what
    /// it opened or locked.
    is_doubtful: bool,
}

#[derive(Debug)]
pub struct Client {
    link: Link,
    /// How long to wait after the next failure.
    retry: u64,
    /// When the server last said something.
    heard: u64,
    id: Option<Id>,
    /// An id under which the client had a session once, for what it may have
    /// back under the next.
    last: Option<Id>,
    session: Option<SessionId>,
    /// The connection belongs to the session.
    is_bound: bool,
    /// One that is not in use any more, of which the server does not know. If
    /// the client loses another one before it could say so, the first one stays
    /// at the server until the client is gone and its lease is over.
    old_session: Option<SessionId>,
    alone: Option<Alone>,
    slots: Slots<Own>,
    kept: Vec<Kept>,
    /// The slots, a bit for each, whose requests have to be returned, and those
    /// with opens of callers.
    over: u64,
    openings: u64,
    back: BackChannel,
    opens: Opens,
    locks: locks::Table,
    /// The number of the next open of a caller.
    next_opening: u64,
    /// How long the server keeps what a silent client has.
    lease: u64,
    knows_lease: bool,
    /// When the last request was sent that made the lease begin anew.
    renewed: u64,
    /// The server cannot call back in this session, and can in another. That
    /// is worth one at a time when nothing is on its way, and holds nobody up.
    is_worn: bool,
    /// When the client may replace it for that once more.
    replace_after: u64,
    /// The connection has to belong to the session in the other direction too.
    wants_calls_back: bool,
    /// When the client may ask for that once more.
    rebind_after: u64,
    /// The client has said that it wants nothing back.
    is_complete: bool,
    /// What the server says of lost state counts for requests sent after this.
    trusts_after: u64,
    /// When the last request was sent whose reply said that something is lost.
    /// `None` if one that was sent later did not.
    told: Option<u64>,
    /// Until then it may go on to say so, as the client has looked and found
    /// nothing.
    repeats_until: u64,
    /// The client looks for what was lost.
    is_searching: bool,
    /// The client has everything back, and has to hear whether that is all.
    asks_again: bool,
    /// Nothing of the client's own is sent before.
    not_before: u64,
    /// The last one after something of its own failed.
    pause: u64,
    failure: Option<Status>,
    was_ready: bool,
    is_leaving: bool,
}

impl Client {
    /// Takes all the memory that it ever has, but for [`Room`].
    pub fn new(now: u64) -> Result<Client> {
        let mut kept = Vec::new();
        kept.try_reserve_exact(slots::MOST)?;
        kept.resize(slots::MOST, Kept::default());
        Ok(Client {
            link: Link::Down { not_before: now },
            retry: FIRST_RETRY,
            heard: now,
            id: None,
            last: None,
            session: None,
            is_bound: false,
            old_session: None,
            alone: None,
            slots: Slots::new()?,
            kept,
            over: 0,
            openings: 0,
            back: BackChannel::default(),
            opens: Opens::default(),
            locks: locks::Table::default(),
            next_opening: 0,
            lease: FIRST_LEASE,
            knows_lease: false,
            renewed: now,
            is_worn: false,
            replace_after: 0,
            wants_calls_back: false,
            rebind_after: 0,
            is_complete: false,
            trusts_after: 0,
            told: None,
            repeats_until: 0,
            is_searching: false,
            asks_again: false,
            not_before: 0,
            pause: 0,
            failure: None,
            was_ready: false,
            is_leaving: false,
        })
    }

    // What the owner tells.

    pub fn connected(&mut self, now: u64) {
        self.link = Link::Up;
        self.heard = now;
        self.is_bound = false;
    }

    /// The connection ended or did not come about.
    pub fn disconnected(&mut self, now: u64) {
        self.link = Link::Down {
            not_before: now + self.retry,
        };
        self.retry = (self.retry * 2).min(LAST_RETRY);
        self.is_bound = false;
        self.slots.disconnect(now.saturating_add(LAST_TRY));
        if let Some(alone) = &mut self.alone {
            alone.sent = None;
        }
    }

    /// What `poll` wanted to be sent could not be put together or sent. It has
    /// not left.
    pub fn unsent(&mut self, now: u64, sending: &Sending) {
        match &mut self.alone {
            Some(alone) if sending.turn.is_none() => alone.sent = None,
            _ if self.slots.find(sending.xid).is_some() => {
                self.slots.postpone(sending.slot, now);
            }
            _ => {}
        }
        self.postpone(now);
    }

    /// Something of the client's own failed, and may do better after a while.
    fn postpone(&mut self, now: u64) {
        self.pause = next_pause(self.pause);
        self.not_before = self.not_before.max(now.saturating_add(self.pause));
    }

    /// Whether requests of callers can go, but for a free slot.
    pub fn is_ready(&self) -> bool {
        let is_whole = self.over == 0 && !self.are_ill();
        self.is_usable() && self.knows_lease && self.is_complete && is_whole
    }

    fn are_ill(&self) -> bool {
        self.opens.are_ill() || self.locks.are_ill()
    }

    /// Whether there is no connection to the server.
    pub fn is_away(&self) -> bool {
        self.link != Link::Up
    }

    fn is_usable(&self) -> bool {
        self.link == Link::Up && self.session.is_some() && self.is_bound
    }

    /// Why there is no hope for this client, if there never was a session.
    pub fn failure(&self) -> Option<Status> {
        self.failure
    }

    /// Whether what the server granted still counts. Afterwards others may have
    /// it.
    pub fn has_lease(&self, now: u64) -> bool {
        now < self.renewed.saturating_add(self.lease)
    }

    /// Begins a request of a caller. It is sent as the result says.
    pub fn begin(&mut self, now: u64, ask: &Ask) -> Begun {
        if let Some(status) = self.failure {
            return Begun::Failed(status);
        }
        let Some(session) = self.session.filter(|_| self.is_ready()) else {
            return Begun::Wait;
        };
        if ask.opening.is_some() && self.opens.left() <= self.openings.count_ones() as usize {
            return Begun::NeedsRoom;
        }
        let mut entry = Entry::new(Holder::Caller, ask.changes_state);
        entry.only_reads = ask.only_reads;
        entry.limit = ask.limit.map(|every| Limit {
            every,
            next: now.saturating_add(every),
            is_overdue: false,
        });
        let Some(slot) = self.slots.take(entry) else {
            return Begun::Wait;
        };
        self.kept[slot as usize] = Kept {
            opening: ask.opening,
            locking: ask.locking,
            number: self.next_opening,
            is_unsure: false,
            is_doubtful: false,
        };
        if ask.opening.is_some() {
            self.openings |= 1 << slot;
            self.next_opening += 1;
        }
        if let Some(locking) = &ask.locking {
            self.locks.asked(locking);
        }
        match self.slots.send(slot, session, now) {
            Some(sending) => Begun::Go(sending),
            None => Begun::Wait,
        }
    }

    /// The caller with the request in `slot` does not wait for it any more. The
    /// request has to be kept until the slot is named.
    pub fn give_up(&mut self, slot: u32) {
        self.slots.give_up(slot);
        self.leave_request(slot);
    }

    /// Nobody waits for the request in `slot` any more.
    fn leave_request(&mut self, slot: u32) {
        if let Some(locking) = &self.kept[slot as usize].locking {
            self.locks.given_up(locking);
        }
    }

    /// How large a [`Room`] has to be so that there is place for more.
    pub fn room_wanted(&self) -> usize {
        self.opens.count() + self.opens.left() + 1
    }

    /// Takes a larger room for opens. Returns what may be thrown away.
    pub fn grow(&mut self, room: Room) -> Room {
        self.opens.grow(room)
    }

    /// One who had a file open is done with it.
    pub fn close(&mut self, open: OpenId, access: u32) {
        self.opens.close(open, access);
    }

    /// What names an open in a read or a write.
    pub fn state(&self, open: OpenId) -> core::result::Result<StateId, Status> {
        self.opens.state(open)
    }

    /// An operation with `state` failed as if the server did not know it.
    /// Returns whether it is worth another attempt.
    pub fn doubt(&mut self, open: OpenId, state: StateId) -> bool {
        self.opens.doubt(open, state);
        self.opens.state(open).is_ok()
    }

    /// A place for what one owner locks of a file that is open. The server knows
    /// the owner by `name`, which nobody had before. `None` if that takes more
    /// [room](Client::grow_locks).
    pub fn add_locks(&mut self, open: OpenId, name: u64) -> Option<LockId> {
        let id = self.locks.insert(open, name)?;
        self.opens.locked(open);
        Some(id)
    }

    /// How large a [`LockRoom`] has to be so that there is place for more.
    pub fn lock_room_wanted(&self) -> usize {
        self.locks.room_wanted()
    }

    /// Takes a larger room for locks. Returns what may be thrown away.
    pub fn grow_locks(&mut self, room: LockRoom) -> LockRoom {
        self.locks.grow(room)
    }

    /// What names the open, the owner and the locks in a request. `None` if the
    /// locks are lost.
    pub fn lock_state(&self, id: LockId) -> Option<(StateId, u64, Option<StateId>)> {
        let (open, name, state) = self.locks.state(id)?;
        Some((self.opens.state(open).ok()?, name, state))
    }

    /// Whether the server may still have something locked that nobody wants any
    /// more. A [`Word::Settled`] or [`Word::Gone`] says when that is over.
    pub fn owes_locks(&self, id: LockId) -> bool {
        self.locks.owes(id)
    }

    /// An operation with `state` failed as if the server did not know it.
    pub fn doubt_locks(&mut self, id: LockId, state: StateId) {
        self.locks.doubt(id, state);
    }

    /// The caller who was granted a lock has noted it, or does not want it any
    /// more. In that case it hears [`Word::Settled`] when it is gone.
    pub fn finish_lock(&mut self, id: LockId, is_kept: bool) {
        self.locks.finish(id, is_kept);
    }

    /// The owner has let go of `range`, and hears [`Word::Settled`] when the
    /// server has as well.
    pub fn unlock(&mut self, id: LockId, range: Range) {
        self.locks.unlock(id, range);
    }

    /// The answer to [`Word::Find`]: the first bytes at or behind that one that
    /// the owner has locked.
    pub fn found_lock(&mut self, id: LockId, span: Option<Span>) {
        self.locks.found(id, span);
    }

    /// The answer to [`Word::Lost`] of an owner who had nothing locked.
    pub fn renew_locks(&mut self, id: LockId) {
        self.locks.renew(id);
    }

    /// Nobody wants any of these locks. Their owner hears [`Word::Gone`] when
    /// the server has none of them any more.
    pub fn leave_locks(&mut self, id: LockId) {
        self.locks.leave(id);
    }

    /// Gives back all that the server has of the client, once its callers are
    /// done.
    pub fn leave(&mut self) {
        self.is_leaving = true;
    }

    // What to do.

    /// The next thing to do. To be asked again until there is nothing.
    pub fn poll(&mut self, now: u64) -> Option<Do> {
        if let Some(slot) = slots::each(self.over).next() {
            self.over &= !(1 << slot);
            return Some(Do::Return { slot });
        }
        if let Some(slot) = self.slots.expire(now, self.is_away()) {
            self.leave_request(slot);
            return Some(Do::Expire { slot });
        }
        let opens = &self.opens;
        if let Some((id, name, word, open)) = self.locks.next_word(|open| opens.base(open)) {
            if word == Word::Gone {
                self.opens.unlocked(open);
            }
            return Some(Do::Locks { id, name, word });
        }
        match self.link {
            Link::Down { not_before } if not_before <= now && self.failure.is_none() => {
                self.link = Link::Connecting;
                return Some(Do::Connect);
            }
            Link::Down { .. } | Link::Connecting => return None,
            Link::Up => {}
        }
        if self.failure.is_some() {
            return None;
        }
        if self.is_worn && self.slots.is_idle() && self.alone.is_none() {
            self.lose_session(true);
        }
        if let Some(call) = self.poll_alone(now) {
            return call;
        }
        self.poll_session(now)
    }

    /// What has to be done outside of the session. The outer `None` is for
    /// nothing at all.
    fn poll_alone(&mut self, now: u64) -> Option<Option<Do>> {
        if self.alone.is_none() {
            let errand = match (self.id, self.session) {
                (None, _) if self.is_leaving => return Some(Some(Do::Finished)),
                (None, _) => Errand::Introduce,
                (Some(id), None) if self.is_leaving => Errand::DestroyClient(id.client),
                (Some(id), None) => Errand::CreateSession {
                    client: id.client,
                    sequence: id.sequence,
                },
                (_, Some(session)) if !self.is_bound || self.wants_calls_back => {
                    Errand::Bind(session)
                }
                (_, Some(session)) if self.is_done() => Errand::DestroySession(session),
                _ => Errand::DestroySession(self.old_session?),
            };
            self.alone = Some(Alone {
                errand,
                xid: 0,
                sent: None,
            });
        }
        let alone = self.alone.as_mut()?;
        if alone.sent.is_none() && self.not_before <= now {
            let xid = self.slots.call(None);
            (alone.xid, alone.sent) = (xid, Some(now));
            let sending = Sending {
                slot: u32::MAX,
                xid,
                turn: None,
            };
            return Some(Some(Do::Send(sending, alone.errand)));
        }
        (!self.is_free()).then_some(None)
    }

    /// Whether what the client does outside of the session, if anything, leaves
    /// that alone, as when an old one goes away.
    fn is_free(&self) -> bool {
        self.alone.is_none_or(|alone| match alone.errand {
            Errand::DestroySession(session) => self.old_session == Some(session),
            Errand::Bind(_) => self.is_bound,
            _ => false,
        })
    }

    /// Nothing is left that the server has to hear before the client leaves.
    fn is_done(&self) -> bool {
        self.is_leaving && self.slots.is_idle() && (self.opens.are_spent() || !self.is_ready())
    }

    fn poll_session(&mut self, now: u64) -> Option<Do> {
        let session = self.session?;
        let is_ready = self.is_ready();
        // Requests from before go first, in the slots that they have. Those of
        // callers wait until all is as it was.
        if let Some((slot, sort)) = self.slots.next_unsent(now, !is_ready) {
            let holder = self.slots.entry(slot)?.holder;
            let sending = self.slots.send(slot, session, now)?;
            return Some(match (holder, sort) {
                (Holder::Own(own), _) => Do::Send(sending, self.errand(&own)),
                (_, Sort::Number) => Do::Send(sending, Errand::Number),
                (_, Sort::Whole) => Do::Resend(sending),
            });
        }
        if self.not_before > now {
            return None;
        }
        let own = self.next_own(now)?;
        let changes_state = matches!(own, Own::Open(_) | Own::Lock(_));
        let entry = Entry::new(Holder::Own(own), changes_state);
        // `next_own` looked for a slot.
        let slot = self.slots.take(entry)?;
        let sending = self.slots.send(slot, session, now)?;
        Some(Do::Send(sending, self.errand(&own)))
    }

    fn errand(&self, own: &Own) -> Errand {
        match own {
            Own::Renew => Errand::Number,
            Own::Lease => Errand::Lease,
            Own::Complete => Errand::Complete,
            Own::Open(task) => match self.opens.whose(task) {
                Some((owner, handle)) => Errand::Open {
                    task: *task,
                    owner,
                    handle,
                },
                // None goes away while something is done about it.
                None => Errand::Number,
            },
            Own::Lock(task) => match (self.opens.file(task.open), self.opens.state(task.open)) {
                (Some((owner, handle)), open) => Errand::Lock {
                    task: *task,
                    owner,
                    handle,
                    open: open.unwrap_or(StateId::ANONYMOUS),
                },
                (None, _) => Errand::Number,
            },
        }
    }

    fn next_own(&mut self, now: u64) -> Option<Own> {
        if !self.slots.has_own() {
            return None;
        }
        if let Some(own) = self.first_own() {
            return (!self.is_doing(own)).then_some(own);
        }
        let openings = self.under_way();
        if let Some(task) = self.opens.next_task(now, self.is_complete, openings) {
            return Some(Own::Open(task));
        }
        let opens = &self.opens;
        if let Some(task) = self.locks.next_task(now, |open| opens.base(open)) {
            return Some(Own::Lock(task));
        }
        if now >= self.renewal() {
            if self.is_doing(Own::Renew) {
                return None;
            }
            self.asks_again = false;
            return Some(Own::Renew);
        }
        None
    }

    fn under_way(&self) -> Openings {
        let numbers = slots::each(self.openings).map(|slot| self.kept[slot as usize].number);
        Openings {
            next: self.next_opening,
            oldest: numbers.min(),
        }
    }

    /// What has to be done before anything else, if it is not done.
    fn first_own(&self) -> Option<Own> {
        if !self.knows_lease {
            return Some(Own::Lease);
        }
        let are_there = self.opens.are_reclaimed() && self.locks.are_reclaimed();
        let is_next = !self.is_complete && are_there;
        is_next.then_some(Own::Complete)
    }

    /// Whether `own` has a slot already.
    fn is_doing(&self, own: Own) -> bool {
        self.slots
            .own()
            .any(|entry| entry.holder == Holder::Own(own))
    }

    /// When the lease has to begin anew, or the server has something to say.
    fn renewal(&self) -> u64 {
        if self.asks_again {
            // What it says to a request that was sent earlier does not count.
            return self.trusts_after.saturating_add(1);
        }
        self.renewed.saturating_add(self.lease / 3 * 2)
    }

    /// When to call [`poll`](Self::poll) again if nothing happens before.
    pub fn next_time(&self) -> Option<u64> {
        let next = match self.link {
            _ if self.failure.is_some() => None,
            Link::Down { not_before } => Some(not_before),
            Link::Connecting => None,
            Link::Up => self.next_step(),
        };
        next.into_iter().chain(self.slots.next_expiry()).min()
    }

    fn next_step(&self) -> Option<u64> {
        let mut times = [None; 4];
        if self.alone.is_some_and(|alone| alone.sent.is_none()) {
            times[0] = Some(self.not_before);
        }
        if self.is_usable() && self.is_free() {
            times[1] = self.slots.next_send(!self.is_ready());
            if self.slots.has_own() {
                let (next, renewal) = match self.first_own() {
                    Some(own) => ((!self.is_doing(own)).then_some(0), None),
                    None => {
                        let is_due = !self.is_doing(Own::Renew);
                        let renewal = is_due.then(|| self.renewal());
                        let next = self.opens.next_time(self.is_complete, self.under_way());
                        let locks = self.locks.next_time(|open| self.opens.base(open));
                        (next.into_iter().chain(locks).min(), renewal)
                    }
                };
                times[2] = next.map(|time| time.max(self.not_before));
                times[3] = renewal.map(|time| time.max(self.not_before));
            }
        }
        times.into_iter().flatten().min()
    }

    // What the server says.

    /// Takes a record from the connection. An error means that it makes no
    /// sense, and the connection has to end.
    pub fn received(&mut self, now: u64, record: Reader<'_>) -> Result<Received> {
        let received = self.hear(now, record);
        self.end_search();
        received
    }

    fn hear(&mut self, now: u64, record: Reader<'_>) -> Result<Received> {
        let message = Message::read(record)?;
        self.heard = now;
        let reply = match message {
            Message::Call(_) => return Ok(Received::Call),
            Message::Reply(reply) => reply,
        };
        let answers = match reply.outcome {
            Ok(results) => Answers::read(results).map_err(Failure::Error),
            Err(Refusal::Auth(_)) => Err(Failure::Status(Status::ACCESS)),
            Err(_) => Err(Failure::Status(Status::SERVERFAULT)),
        };
        if let Some(alone) = self.alone.filter(|alone| alone.xid == reply.xid) {
            if let Some(sent) = alone.sent {
                self.alone = None;
                return self.answered_alone(now, sent, alone.errand, answers);
            }
        }
        match self.slots.find(reply.xid) {
            // One that the client does not wait for. A server that means well
            // sends none, but it harms nobody.
            None => Ok(Received::Nothing),
            Some(slot) => self.answered(now, slot, answers),
        }
    }

    fn answered_alone(
        &mut self,
        now: u64,
        sent: u64,
        errand: Errand,
        answers: core::result::Result<Answers<'_>, Failure>,
    ) -> Result<Received> {
        if matches!(errand, Errand::Bind(_)) {
            self.wants_calls_back = false;
        }
        let result = answers.and_then(|mut answers| self.take_alone(sent, errand, &mut answers));
        let status = match result {
            Ok(()) => {
                self.not_before = 0;
                return Ok(Received::Nothing);
            }
            Err(Failure::Error(error)) => return Err(error),
            Err(Failure::Status(status)) => status,
        };
        self.not_before = 0;
        self.postpone(now);
        match (errand, status) {
            (_, Status::DELAY) => {}
            (Errand::DestroySession(session), _) => self.forget_session(session),
            (Errand::DestroyClient(_), _) => self.id = None,
            // The client introduces itself anew.
            (Errand::CreateSession { .. }, Status::STALE_CLIENTID | Status::SEQ_MISORDERED) => {
                self.id = None
            }
            (Errand::Bind(session), Status::BADSESSION | Status::DEADSESSION) => {
                if self.session == Some(session) {
                    self.lose_session(false);
                }
                self.not_before = 0;
            }
            // One that does not know the operation needs none.
            (Errand::Bind(session), _) => self.is_bound |= self.session == Some(session),
            _ if self.was_ready => self.not_before = now + LAST_RETRY,
            // It never worked, and the same again would fail again.
            _ => self.failure = Some(status),
        }
        Ok(Received::Nothing)
    }

    fn take_alone(&mut self, sent: u64, errand: Errand, answers: &mut Answers<'_>) -> Answer<()> {
        match errand {
            Errand::Introduce => {
                let server = answers.exchange_id()?;
                self.id = Some(Id {
                    client: server.client,
                    sequence: server.sequence,
                    scope: hash(server.scope.slices().flatten()),
                });
            }
            Errand::CreateSession { .. } => {
                let created = answers.create_session()?;
                self.begin_session(sent, &created);
            }
            Errand::Bind(session) => {
                answers.bind_connection(&session)?;
                self.is_bound |= self.session == Some(session);
            }
            Errand::DestroySession(session) => {
                answers.done(Operation::DESTROY_SESSION)?;
                self.forget_session(session);
            }
            Errand::DestroyClient(_) => {
                answers.done(Operation::DESTROY_CLIENTID)?;
                self.id = None;
            }
            // These go in a slot.
            _ => {}
        }
        Ok(())
    }

    fn forget_session(&mut self, session: SessionId) {
        if self.old_session == Some(session) {
            self.old_session = None;
        } else if self.session == Some(session) {
            self.session = None;
        }
    }

    /// `sent` is when it was asked for.
    fn begin_session(&mut self, sent: u64, created: &Session) {
        let Some(id) = &mut self.id else {
            return;
        };
        id.sequence = id.sequence.wrapping_add(1);
        let id = *id;
        let last = self.last.replace(id);
        let is_known = last.is_some_and(|last| last.client == id.client);
        // Nothing of what is still in a slot was carried out in this session.
        // Only what may have left something at the server matters there, and
        // only if the server still has it.
        for slot in 0..slots::MOST as u32 {
            let is_gone = !is_known || slot >= created.fore.slots;
            if is_gone && self.slots.entry(slot).is_some() {
                self.end(slot, false);
                self.give_back(slot);
            }
        }
        self.slots.open(created.fore.slots);
        self.back.open(created.back.slots);
        self.session = Some(created.id);
        // The one that creates a session belongs to it.
        self.is_bound = true;
        if is_known {
            return;
        }
        self.is_complete = false;
        self.knows_lease = false;
        self.renewed = sent;
        self.trusts_after = self.heard;
        (self.told, self.repeats_until) = (None, 0);
        (self.is_searching, self.asks_again) = (false, false);
        if let Some(last) = last {
            let may_reclaim = last.scope == id.scope;
            self.opens.lose(match may_reclaim {
                true => Loss::Restart,
                false => Loss::All,
            });
            self.locks.lose(Some(may_reclaim));
        }
    }

    /// The session cannot be used any more. `is_there` is whether the server
    /// may still have it.
    fn lose_session(&mut self, is_there: bool) {
        self.old_session = self
            .session
            .take()
            .filter(|_| is_there)
            .or(self.old_session);
        self.is_bound = false;
        self.is_worn = false;
        for slot in 0..slots::MOST as u32 {
            let Some(entry) = self.slots.entry(slot) else {
                continue;
            };
            // One who waits asks again. What nobody waits for goes on if it may
            // leave something at the server, and so does an open or a lock: who
            // asked for it could be gone before asking again.
            let kept = &self.kept[slot as usize];
            let leaves_something = kept.opening.is_some() || kept.locking.is_some();
            let goes_on = entry.holder == Holder::Nobody || leaves_something;
            if goes_on && entry.changes_state {
                self.kept[slot as usize].is_unsure = true;
                self.slots.put_back(slot, 0);
                continue;
            }
            let is_own = matches!(entry.holder, Holder::Own(_));
            self.end(slot, false);
            if !is_own {
                self.give_back(slot);
            }
        }
        self.opens.forget_requests();
        self.locks.forget_requests();
    }

    /// Has `poll` name a slot whose request is over.
    fn give_back(&mut self, slot: u32) {
        self.over |= 1 << slot;
    }

    /// Frees a slot.
    fn end(&mut self, slot: u32, is_used: bool) -> Option<Entry<Own>> {
        let kept = core::mem::take(&mut self.kept[slot as usize]);
        if let Some(locking) = &kept.locking {
            self.locks.unasked(locking);
        }
        self.openings &= !(1 << slot);
        self.slots.free(slot, is_used)
    }

    fn answered(
        &mut self,
        now: u64,
        slot: u32,
        answers: core::result::Result<Answers<'_>, Failure>,
    ) -> Result<Received> {
        let Some(&entry) = self.slots.entry(slot) else {
            return Ok(Received::Nothing);
        };
        let sort = entry.sort();
        let mut answers = match answers {
            Ok(answers) => answers,
            Err(Failure::Error(error)) => return Err(error),
            // The call did not get as far as its slot.
            Err(Failure::Status(status)) => {
                return Ok(self.refuse(now, slot, &entry, status));
            }
        };
        let status = match answers.sequence() {
            Ok(sequenced) => {
                // It is about another request, whatever its number says.
                if !self.slots.is_answer(slot, &sequenced, self.session) {
                    return Err(Error::Garbled);
                }
                self.slots.adjust(sequenced.highest, sequenced.target);
                self.heed(entry.sent().unwrap_or(0), sequenced.flags);
                Status::OK
            }
            Err(Failure::Status(status)) => status,
            Err(Failure::Error(error)) => return Err(error),
        };
        match Verdict::of(status, sort) {
            Verdict::Done => {}
            Verdict::Refused(status) => return Ok(self.refuse(now, slot, &entry, status)),
            Verdict::Later => {
                self.slots.postpone(slot, now);
                return Ok(Received::Nothing);
            }
            Verdict::Forgotten => return Ok(self.forgotten(slot, &entry)),
            Verdict::Unbound => {
                self.is_bound = false;
                self.slots.put_back(slot, 0);
                return Ok(Received::Nothing);
            }
            Verdict::NoSlot => {
                let has_any = self.slots.retire(slot);
                if !has_any {
                    self.lose_session(true);
                    return Ok(Received::Nothing);
                }
                return Ok(self.again(slot, &entry, false));
            }
            Verdict::NoSession => {
                let is_there = !matches!(status, Status::BADSESSION | Status::DEADSESSION);
                self.lose_session(is_there);
                // One that says so of every session is not asked without end.
                self.postpone(now);
                return Ok(Received::Nothing);
            }
        }
        // The server is there and in order.
        self.retry = FIRST_RETRY;
        match answers.status() {
            Status::RETRY_UNCACHED_REP if sort == Sort::Whole => {
                return Ok(self.forgotten(slot, &entry));
            }
            Status::OK => self.pause = 0,
            // The session is from before a restart.
            Status::DEADSESSION => {
                self.lose_session(false);
                return Ok(Received::Nothing);
            }
            _ => {}
        }
        let kept = self.kept[slot as usize];
        let opened = kept.opening.zip(read_open(answers.clone()));
        let locked = kept.locking.zip(read_lock(answers.clone()));
        let is_later = matches!(answers.status(), Status::DELAY | Status::GRACE);
        if kept.is_unsure && is_later && opened.is_none() && locked.is_none() {
            // What the first attempt left at the server is there until this
            // one says so.
            self.slots.repeat(slot, now);
            return Ok(Received::Nothing);
        }
        self.end(slot, true);
        match entry.holder {
            Holder::Own(own) => {
                self.answered_own(now, own, &mut answers)?;
                Ok(Received::Nothing)
            }
            _ if sort == Sort::Number => Ok(Received::Again { slot }),
            holder => {
                let is_wanted = holder == Holder::Caller;
                if let Some((locking, state)) = locked {
                    self.locks.granted(&locking, state, is_wanted);
                    if kept.is_doubtful {
                        self.locks.doubt_grant(&locking);
                    }
                }
                let open = opened.and_then(|(opening, (handle, opened))| {
                    let Opening { owner, access } = opening;
                    let id = self
                        .opens
                        .opened(owner, handle, access, &opened, is_wanted)?;
                    if kept.is_doubtful {
                        self.opens.doubt(id, opened.state);
                    }
                    Some(id)
                });
                Ok(Received::Answer { slot, open })
            }
        }
    }

    /// What the server says of the client's state with a request that was sent
    /// at `sent`.
    fn heed(&mut self, sent: u64, flags: u32) {
        if flags & lost::ALL == 0 {
            self.renewed = self.renewed.max(sent);
        }
        // Some servers never call back, so none of this is done often.
        if flags & lost::CALLS_BACK_FAIL != 0 && sent > self.replace_after {
            self.is_worn = true;
            self.replace_after = self.heard + self.lease;
        }
        let is_cut = flags & (lost::NO_CALLS_BACK | lost::NO_CALLS_BACK_IN_SESSION) != 0;
        if is_cut && sent > self.rebind_after {
            self.wants_calls_back = true;
            self.rebind_after = self.heard + self.lease;
        }
        let some = lost::ALL | lost::SOME | lost::BY_ADMINISTRATOR;
        let is_told = flags & (lost::RESTARTED | some) != 0;
        let is_well = self.is_complete && !self.are_ill();
        if sent <= self.trusts_after {
            // It may be about what was found since, or about something new.
            self.asks_again |= is_told && is_well && self.repeats_until < self.heard;
            return;
        }
        // It says so until the client has set things right, or forever if that is
        // about something that the client does not know. After a reply without
        // it, it is about something else.
        if !is_told {
            (self.trusts_after, self.repeats_until) = (sent, 0);
            self.told = self.told.filter(|&told| told > sent);
            return;
        }
        self.told = self.told.max(Some(sent));
        if sent <= self.repeats_until || !is_well {
            return;
        }
        if flags & lost::RESTARTED != 0 {
            self.is_complete = false;
            self.opens.lose(Loss::Restart);
            self.locks.lose(Some(true));
            self.doubt_kept();
            self.trusts_after = self.heard;
        } else {
            self.opens.lose(Loss::Some);
            self.locks.lose(None);
            self.doubt_kept();
            self.trusts_after = self.heard;
            self.is_searching = true;
        }
    }

    /// What callers open and lock just now may be among what was lost.
    fn doubt_kept(&mut self) {
        let leave = |kept: &&mut Kept| kept.opening.is_some() || kept.locking.is_some();
        let kept = self.kept.iter_mut().filter(leave);
        kept.for_each(|kept| kept.is_doubtful = true);
    }

    /// If the client has just looked for what was lost: something else may have
    /// gone meanwhile, of which the server says nothing but what it said before.
    /// So the client asks and looks again until it finds nothing.
    fn end_search(&mut self) {
        if self.opens.take_replaced() {
            self.locks.lose(None);
        }
        if self.are_ill() || !self.is_complete {
            return;
        }
        let was_searching = core::mem::take(&mut self.is_searching);
        let has_found = self.opens.take_found() | self.locks.take_found();
        if has_found {
            // Replies to older requests may be about what was found.
            self.trusts_after = self.heard;
            self.repeats_until = 0;
            self.asks_again |= self.told.is_some();
        } else if was_searching && self.told.is_some() {
            self.repeats_until = self.heard + self.lease;
        }
    }

    /// The server did not carry out the request in `slot`, for `status`.
    fn refuse(&mut self, now: u64, slot: u32, entry: &Entry<Own>, status: Status) -> Received {
        self.end(slot, false);
        if let Holder::Own(own) = entry.holder {
            self.failed_own(now, own, status);
            return Received::Nothing;
        }
        Received::Refused { slot, status }
    }

    /// The request in `slot` was carried out, and what came of it is gone. One
    /// that opened or locked a file is carried out once more even if nobody waits
    /// for it: only its reply names what has to go.
    fn forgotten(&mut self, slot: u32, entry: &Entry<Own>) -> Received {
        let kept = &mut self.kept[slot as usize];
        if kept.opening.is_none() && kept.locking.is_none() {
            return self.again(slot, entry, true);
        }
        kept.is_unsure = true;
        self.slots.repeat_now(slot);
        Received::Nothing
    }

    fn again(&mut self, slot: u32, entry: &Entry<Own>, is_used: bool) -> Received {
        self.end(slot, is_used);
        match entry.holder {
            Holder::Own(Own::Open(task)) => {
                self.opens.release(&task);
                Received::Nothing
            }
            Holder::Own(Own::Lock(task)) => {
                self.locks.release(&task);
                Received::Nothing
            }
            Holder::Own(_) => Received::Nothing,
            _ => Received::Again { slot },
        }
    }

    fn answered_own(&mut self, now: u64, own: Own, answers: &mut Answers<'_>) -> Result<()> {
        match own {
            Own::Renew => {}
            Own::Lease => {
                let lease = answers.done(Operation::PUTROOTFH);
                match lease.and_then(|()| answers.filesystem()) {
                    Ok(filesystem) => {
                        self.lease = u64::from(filesystem.lease.max(1)) * SECOND;
                        self.knows_lease = true;
                    }
                    Err(Failure::Error(error)) => return Err(error),
                    Err(Failure::Status(status)) => self.failed_own(now, own, status),
                }
            }
            Own::Complete => match answers.done(Operation::RECLAIM_COMPLETE) {
                Ok(()) | Err(Failure::Status(Status::COMPLETE_ALREADY)) => {
                    self.is_complete = true;
                    self.was_ready = true;
                    self.trusts_after = now;
                }
                Err(Failure::Error(error)) => return Err(error),
                Err(Failure::Status(status)) => self.failed_own(now, own, status),
            },
            Own::Open(task) => self.answered_open(now, &task, answers),
            Own::Lock(task) => {
                let answer = task.read(answers);
                self.locks.done(now, &task, answer);
            }
        }
        Ok(())
    }

    /// Something that every server has to do for a client failed.
    fn failed_own(&mut self, now: u64, own: Own, status: Status) {
        self.postpone(now);
        match own {
            Own::Open(task) => {
                let failed = Err(Failure::Status(status));
                match task.work {
                    Work::Reclaim | Work::Reopen => self.opens.reopened(now, &task, failed),
                    _ => self.opens.done(now, &task, failed.map(|_| ())),
                }
            }
            Own::Lock(task) => self.locks.done(now, &task, Err(Failure::Status(status))),
            Own::Lease | Own::Complete if !self.was_ready && status != Status::DELAY => {
                self.failure = Some(status);
            }
            _ => {}
        }
    }

    fn answered_open(&mut self, now: u64, task: &Task, answers: &mut Answers<'_>) {
        let put = match task.work {
            Work::Test | Work::Free => Ok(()),
            _ => answers.done(Operation::PUTFH),
        };
        match task.work {
            Work::Reclaim | Work::Reopen => {
                let opened = put.and_then(|()| answers.open());
                self.opens.reopened(now, task, opened);
            }
            Work::Downgrade(_) => {
                let state = put.and_then(|()| answers.downgrade());
                self.opens.downgraded(now, task, state);
            }
            Work::Test => {
                self.opens.done(now, task, read_test(answers));
            }
            Work::Free => {
                let freed = answers.done(Operation::FREE_STATEID);
                self.opens.done(now, task, freed);
            }
            Work::Close => {
                let closed = put.and_then(|()| answers.close());
                self.opens.done(now, task, closed);
            }
            Work::Return(_) => {
                let returned = put.and_then(|()| answers.done(Operation::DELEGRETURN));
                self.opens.done(now, task, returned);
            }
        }
    }

    /// Does what the server asks for with a call back.
    pub fn called(&mut self, callback: Callback) -> callback::Answer {
        let (opens, locks, slots) = (&mut self.opens, &mut self.locks, &mut self.slots);
        self.back
            .carry_out(callback, self.session, |demand| match demand {
                // The reply that gives it may still be on its way. It goes back
                // unasked then.
                Demand::Return { state, .. } => match opens.recall(state) {
                    true => Status::OK,
                    false => Status::BAD_STATEID,
                },
                Demand::Slots { highest } => {
                    slots.adjust(*highest, *highest);
                    Status::OK
                }
                Demand::LockIsFree { owner, .. } => {
                    locks.may_be_free(owner.as_slice());
                    Status::OK
                }
                // Delegations go back at once, so there are none to spare.
                Demand::ReturnSome { .. } => Status::OK,
                Demand::Other(status) => *status,
            })
    }
}

impl LockTask {
    /// What came of it. The state is that of a lock that was had back.
    fn read(&self, answers: &mut Answers<'_>) -> Answer<Option<StateId>> {
        if !matches!(self.work, LockWork::Test | LockWork::Free) {
            answers.done(Operation::PUTFH)?;
        }
        match self.work {
            LockWork::Reclaim(_) => match answers.lock()? {
                Locked::Granted(state) => Ok(Some(state)),
                Locked::Denied(_) => Err(Status::DENIED.into()),
            },
            // Whether the server forgets the name of them does not matter then.
            LockWork::Unlock(_) | LockWork::Leave => answers.unlock().map(|_| None),
            LockWork::Test => read_test(answers).map(|()| None),
            LockWork::Free => answers.done(Operation::FREE_STATEID).map(|()| None),
        }
    }
}

/// The state of the locks after a LOCK of a caller that was granted.
fn read_lock(mut answers: Answers<'_>) -> Option<StateId> {
    answers.done(Operation::PUTFH).ok()?;
    match answers.lock().ok()? {
        Locked::Granted(state) => Some(state),
        Locked::Denied(_) => None,
    }
}

/// Whether the server knows the one state that it was asked after.
fn read_test(answers: &mut Answers<'_>) -> Answer<()> {
    let mut states = answers.test_states(1)?;
    match states.next().unwrap_or(Status::BAD_STATEID) {
        Status::OK => Ok(()),
        status => Err(status.into()),
    }
}

/// The file that an OPEN of a caller opened.
fn read_open(mut answers: Answers<'_>) -> Option<(Handle, Opened)> {
    answers.done(Operation::PUTFH).ok()?;
    let opened = answers.open().ok()?;
    // Without a handle there is no way to use it, nor to close it.
    Some((answers.handle().ok()?, opened))
}
