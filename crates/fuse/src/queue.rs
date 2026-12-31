//! The requests of a mounted filesystem on their way to the server and back.
//!
//! A request is sent, taken by a reader of the device, and answered by a
//! writer. The copies in between touch the memory of a program and can wait,
//! so each is a step of its own: [`Queue::take`] and [`Queue::copied`] on
//! the way out, [`Queue::answer`] and [`Queue::finish`] on the way back. The
//! caller holds a lock around each step and none around the copies.
//!
//! The server can write anything at any time. A number that is not that of a
//! request it has read through the same descriptor and not answered yet is
//! `ENOENT` and changes nothing.
//!
//! A task that is killed stops waiting, but the server may still act on a
//! request that it has read. Such an orphan stays in the queue until its
//! answer comes, so that its effect is known to be over. New requests wait
//! while there are too many orphans, which bounds the memory they take.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::{mem, ops::Bound};

use abi::Errno;

use crate::{
    init::Session,
    proto::{
        flags, BatchForgetIn, Forget, ForgetIn, InHeader, InterruptIn, Opcode, OutHeader, Wire,
        WriteIn, INTERRUPT_BIT, MIN_READ, RESEND_BIT,
    },
    request::{Request, Size},
};

/// The orphans at which new requests wait.
pub const MAX_ORPHANS: usize = 1024;
/// The step between the numbers of requests, which leaves room for
/// [`INTERRUPT_BIT`].
const STEP: u64 = 2;
/// How many forgets go out for eight requests, when both wait.
const FORGETS_IN_A_ROW: i32 = 16;
const REQUESTS_IN_A_ROW: i32 = 8;
/// The most forgets in one message, however much room the reader has: with
/// them it takes no more than a page.
const FORGETS_AT_ONCE: usize = (4096 - InHeader::SIZE - BatchForgetIn::SIZE) / Forget::SIZE;

/// Who a request is from, as the server's namespaces name them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ids {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
}

/// How a request is sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct How {
    /// Only so many of these are with the server at once.
    pub background: bool,
    /// Nobody waits for the answer.
    pub orphan: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Behind the limit on background requests.
    Held,
    /// At this place among the requests for the next reader.
    Pending(i64),
    /// A reader copies it out.
    Reading,
    /// The server has it, through this device.
    Sent(u32),
    /// A writer copies its answer in.
    Answering,
    /// The server that had it is gone, and nobody waits for it.
    Lost,
}

struct Entry<T> {
    what: T,
    opcode: Opcode,
    node: u64,
    ids: Ids,
    len: usize,
    extensions: u16,
    answer: Size,
    /// The number the server gave for what it asked for itself.
    number: Option<u64>,
    stage: Stage,
    how: How,
    /// Somebody waited for the answer and does not any more.
    abandoned: bool,
    interrupted: bool,
    resent: bool,
    sent_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The answer to `INIT` is not there.
    Starting,
    Ready,
    /// The answer to `INIT` was none the kernel can work with.
    Refused,
    /// The connection is gone. Readers hear `ECONNABORTED` if it was
    /// aborted and the server asked to be told.
    Dead {
        told: bool,
    },
}

/// Why there is no answer to a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The server says so, or never got to it.
    Error(Errno),
    /// The server did what it was asked to, but there was no memory for its
    /// answer.
    Unstored,
}

impl Failure {
    /// What whoever waited for the answer hears.
    pub fn errno(self) -> Errno {
        match self {
            Failure::Error(err) => err,
            Failure::Unstored => Errno::ENOMEM,
        }
    }
}

/// A request that is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended<T> {
    pub what: T,
    /// Nobody waits for it: what the answer gave has to be given back.
    pub orphan: bool,
    pub outcome: Result<(), Failure>,
}

/// Which requests [`Queue::end_next`] ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// Every one, as the connection is gone.
    All,
    /// Those that were read through this device, which closed.
    ReadThrough(u32),
    /// Those that [`Queue::resend`] does not send again.
    Lost,
}

/// What a reader of the device gets.
#[derive(Debug, PartialEq, Eq)]
pub enum Taken<T> {
    /// A whole message, which nobody answers.
    Message(Vec<u8>),
    /// A request: this header, then what the caller has of it. It is with
    /// the server once [`Queue::copied`] is told so.
    Request { key: u64, header: Vec<u8>, what: T },
    /// A request that the reader has no room for, which is over. There may
    /// be another.
    TooLarge(Ended<T>),
}

/// What a message from the server is.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer<T> {
    /// About an interrupt, and dealt with.
    Interrupt,
    /// The answer to a request, whose body the caller copies before it
    /// calls [`Queue::finish`].
    Body { key: u64, what: T },
    /// The request is over with an error. The writer gets `written`.
    Ended {
        ended: Ended<T>,
        written: Result<(), Errno>,
    },
}

/// What became of a request that nobody waits for any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abandoned {
    /// The server never sees it.
    Unsent,
    /// The server has it, and its end will be told.
    Orphan,
    /// It had ended before.
    Ended,
}

/// A forget that has its memory, so that sending it takes none. Whoever
/// remembers a node keeps one for it: a node often goes because memory is
/// short.
#[derive(Debug, Default)]
pub struct Ticket(Box<Link>);

#[derive(Debug, Default)]
struct Link {
    forget: Forget,
    next: Option<Box<Link>>,
}

/// Forgets that wait for a reader. Which goes first makes no difference to
/// a server, so the last one that came does.
#[derive(Debug, Default)]
pub struct Forgets {
    first: Option<Box<Link>>,
    len: usize,
}

impl Forgets {
    fn push(&mut self, mut ticket: Ticket, forget: Forget) {
        ticket.0.forget = forget;
        ticket.0.next = self.first.take();
        self.first = Some(ticket.0);
        self.len += 1;
    }

    fn pop(&mut self) -> Option<Forget> {
        let mut link = self.first.take()?;
        self.first = link.next.take();
        self.len -= 1;
        Some(link.forget)
    }

    fn is_empty(&self) -> bool {
        self.first.is_none()
    }
}

impl Drop for Forgets {
    /// Frees the links one after the other: each inside the one before it
    /// would take a stack as deep as the list is long.
    fn drop(&mut self) {
        while self.pop().is_some() {}
    }
}

pub struct Queue<T> {
    state: State,
    session: Session,
    last: u64,
    /// All that are not over, by number.
    entries: BTreeMap<u64, Entry<T>>,
    held: BTreeSet<u64>,
    /// What the next readers take, by place.
    pending: BTreeMap<i64, u64>,
    interrupts: BTreeSet<u64>,
    forgets: Forgets,
    /// Forgets that go before the next request, or if negative the requests
    /// that have gone before the next forget.
    turn: i32,
    /// Whether the server knows interrupts.
    interrupting: bool,
    /// Background requests, and those of them that are not held.
    background: usize,
    active: usize,
    orphans: usize,
    devices: BTreeSet<u32>,
    next_device: u32,
    /// How often the server took something or was done with it.
    heard: u64,
}

/// What a server has yet to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owed {
    pub opcode: Opcode,
    /// When the request was sent, in nanoseconds, if it waits for an answer.
    pub since: Option<u64>,
}

/// What a queue goes on with under another kernel: its server owes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtRest {
    pub life: Life,
    /// What was agreed on last, which holds only for one that serves or did.
    pub session: Session,
    /// The numbers of the last request and of the next device.
    pub last: u64,
    pub next_device: u32,
    /// Whether the server knows interrupts.
    pub interrupting: bool,
}

/// How far the connection of a queue has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Life {
    Serves,
    /// The answer to `INIT` was none the kernel can work with.
    Refused,
    /// `told` is whether readers hear that somebody ended it.
    Over {
        told: bool,
    },
}

impl<T: Clone> Default for Queue<T> {
    fn default() -> Self {
        Queue::new()
    }
}

impl<T: Clone> Queue<T> {
    pub fn new() -> Queue<T> {
        Queue {
            state: State::Starting,
            session: Session::default(),
            last: 0,
            entries: BTreeMap::new(),
            held: BTreeSet::new(),
            pending: BTreeMap::new(),
            interrupts: BTreeSet::new(),
            forgets: Forgets::default(),
            turn: FORGETS_IN_A_ROW,
            interrupting: true,
            background: 0,
            active: 0,
            orphans: 0,
            devices: BTreeSet::new(),
            next_device: 0,
            heard: 0,
        }
    }

    /// What another kernel needs to go on. Nothing if the server has anything
    /// left to do.
    pub fn at_rest(&self) -> Option<AtRest> {
        let life = match self.state {
            State::Starting => return None,
            State::Ready => Life::Serves,
            State::Refused => Life::Refused,
            State::Dead { told } => Life::Over { told },
        };
        let is_idle = self.entries.is_empty() && self.forgets.is_empty();
        is_idle.then_some(AtRest {
            life,
            session: self.session,
            last: self.last,
            next_device: self.next_device,
            interrupting: self.interrupting,
        })
    }

    /// The queue that another kernel left, with the numbers of the `devices`
    /// that are open.
    pub fn go_on(left: &AtRest, devices: impl Iterator<Item = u32>) -> Queue<T> {
        Queue {
            state: match left.life {
                Life::Serves => State::Ready,
                Life::Refused => State::Refused,
                Life::Over { told } => State::Dead { told },
            },
            session: left.session,
            last: left.last,
            interrupting: left.interrupting,
            devices: devices.collect(),
            next_device: left.next_device,
            ..Queue::new()
        }
    }

    /// Adds an open file of the device, which gets a number.
    pub fn open_device(&mut self) -> u32 {
        let device = self.next_device;
        self.next_device += 1;
        self.devices.insert(device);
        device
    }

    /// Closes a device, and returns which requests that ends. The last one
    /// takes the connection with it.
    pub fn close_device(&mut self, device: u32) -> Ending {
        self.devices.remove(&device);
        if self.devices.is_empty() {
            return self.abort(false);
        }
        Ending::ReadThrough(device)
    }

    /// Takes what the answer to `INIT` came to.
    pub fn start(&mut self, session: Result<Session, Errno>) {
        if self.state != State::Starting {
            return;
        }
        match session {
            Ok(session) => {
                self.session = session;
                self.state = State::Ready;
            }
            Err(_) => self.state = State::Refused,
        }
    }

    /// Whether a request can be sent now, or has to wait for the server to
    /// start, to answer for orphans, or to do background requests.
    pub fn ready(&self, background: bool) -> Result<bool, Errno> {
        match self.state {
            State::Dead { .. } => Err(Errno::ENOTCONN),
            State::Refused => Err(Errno::ECONNREFUSED),
            State::Starting => Ok(false),
            State::Ready => {
                let full = background && self.background >= self.max_background();
                Ok(!full && self.orphans < MAX_ORPHANS)
            }
        }
    }

    pub fn is_dead(&self) -> bool {
        matches!(self.state, State::Dead { .. })
    }

    /// What the server owes for longest, if it owes anything.
    pub fn owes(&self) -> Option<Owed> {
        if self.is_dead() {
            return None;
        }
        let answer = self.entries.values().next();
        answer.map(Entry::owed).or_else(|| {
            let is_left = !self.forgets.is_empty();
            is_left.then_some(Owed {
                opcode: Opcode::Forget,
                since: None,
            })
        })
    }

    /// The answer that the server owes for longest, but for locks that it has
    /// somebody wait for. Those may take any time until it is asked to give
    /// them up.
    pub fn owes_soon(&self) -> Option<Owed> {
        if self.is_dead() {
            return None;
        }
        let is_wait = |entry: &Entry<T>| entry.opcode == Opcode::Setlkw && !entry.interrupted;
        let answer = self.entries.values().find(|entry| !is_wait(entry));
        answer.map(Entry::owed)
    }

    /// Two counts, of what the server was given and of what it did. While they
    /// stay the same, nothing moves.
    pub fn moves(&self) -> (u64, u64) {
        (self.last, self.heard)
    }

    /// The number of requests that are not over.
    pub fn waiting(&self) -> usize {
        self.entries.len()
    }

    /// Whether background requests are not over yet.
    pub fn has_background(&self) -> bool {
        self.background > 0
    }

    /// Whether the server is behind with background requests, so that only
    /// what has to be done should be added.
    pub fn is_congested(&self) -> bool {
        self.background >= self.congestion_threshold()
    }

    pub fn max_background(&self) -> usize {
        self.session.max_background as usize
    }

    pub fn congestion_threshold(&self) -> usize {
        self.session.congestion_threshold as usize
    }

    pub fn set_max_background(&mut self, most: u32) {
        self.session.max_background = most;
        self.release_held();
    }

    pub fn set_congestion_threshold(&mut self, threshold: u32) {
        self.session.congestion_threshold = threshold;
    }

    /// Whether the oldest request had its time. `now` is in nanoseconds.
    pub fn is_expired(&self, now: u64) -> bool {
        let limit = u64::from(self.session.timeout) * 1_000_000_000;
        let oldest = self.entries.values().next();
        limit != 0 && oldest.is_some_and(|entry| now.saturating_sub(entry.sent_at) >= limit)
    }

    /// Sends a request, whether [`Queue::ready`] or not. Returns its number
    /// in this queue.
    pub fn send(
        &mut self,
        request: &Request,
        ids: Ids,
        how: How,
        what: T,
        now: u64,
    ) -> Result<u64, Errno> {
        self.add(request, ids, how, what, None, now)
    }

    /// Sends what the server asked for under a number of its own. Fails if
    /// it asks for more without reading what it got.
    pub fn send_retrieved(
        &mut self,
        request: &Request,
        number: u64,
        what: T,
        now: u64,
    ) -> Result<(), Errno> {
        if self.orphans >= MAX_ORPHANS {
            return Err(Errno::ENOMEM);
        }
        let how = How {
            background: false,
            orphan: true,
        };
        self.add(request, Ids::default(), how, what, Some(number), now)?;
        Ok(())
    }

    fn add(
        &mut self,
        request: &Request,
        ids: Ids,
        how: How,
        what: T,
        number: Option<u64>,
        now: u64,
    ) -> Result<u64, Errno> {
        if self.is_dead() {
            return Err(Errno::ENOTCONN);
        }
        self.last += STEP;
        let key = self.last;
        let entry = Entry {
            what,
            opcode: request.opcode,
            node: request.node,
            ids,
            len: InHeader::SIZE + request.len(),
            extensions: request.extensions,
            answer: request.answer,
            number,
            stage: Stage::Held,
            how,
            abandoned: false,
            interrupted: false,
            resent: false,
            sent_at: now,
        };
        self.entries.insert(key, entry);
        self.orphans += usize::from(how.orphan);
        if how.background {
            self.background += 1;
            self.held.insert(key);
            self.release_held();
        } else {
            self.queue_last(key);
        }
        Ok(key)
    }

    fn queue_last(&mut self, key: u64) {
        let last = self.pending.last_key_value();
        self.queue_at(last.map_or(0, |(place, _)| place + 1), key);
    }

    fn queue_first(&mut self, key: u64) {
        let first = self.pending.first_key_value();
        self.queue_at(first.map_or(0, |(place, _)| place - 1), key);
    }

    fn queue_at(&mut self, place: i64, key: u64) {
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.stage = Stage::Pending(place);
            self.pending.insert(place, key);
        }
    }

    fn release_held(&mut self) {
        while self.active < self.max_background() {
            let Some(key) = self.held.pop_first() else {
                return;
            };
            self.active += 1;
            self.queue_last(key);
        }
    }

    /// Tells the server that lookups of a node are over. Allocates nothing.
    pub fn forget(&mut self, ticket: Ticket, forget: Forget) {
        if !self.is_dead() {
            self.forgets.push(ticket, forget);
        }
    }

    /// The forgets that nobody reads after the end of the connection. There
    /// can be very many, so the caller frees them without its lock.
    pub fn leftover_forgets(&mut self) -> Forgets {
        if self.is_dead() {
            mem::take(&mut self.forgets)
        } else {
            Forgets::default()
        }
    }

    /// Whether a reader gets something without waiting.
    pub fn is_readable(&self) -> bool {
        self.is_dead()
            || !self.interrupts.is_empty()
            || !self.forgets.is_empty()
            || !self.pending.is_empty()
    }

    /// Takes the next message for a reader with room for `room` bytes.
    pub fn take(&mut self, room: usize) -> Result<Option<Taken<T>>, Errno> {
        let taken = self.take_next(room)?;
        self.heard += u64::from(taken.is_some());
        Ok(taken)
    }

    fn take_next(&mut self, room: usize) -> Result<Option<Taken<T>>, Errno> {
        let largest = InHeader::SIZE + WriteIn::SIZE + self.session.max_write as usize;
        if room < largest.max(MIN_READ) {
            return Err(Errno::EINVAL);
        }
        if self.is_dead() {
            return Err(self.end_of_reads());
        }
        if let Some(key) = self.interrupts.pop_first() {
            return Ok(Some(Taken::Message(self.interrupt_message(key))));
        }
        if !self.forgets.is_empty() {
            // Only a request that waits makes this a matter of turns.
            if self.pending.is_empty() {
                return Ok(Some(Taken::Message(self.forget_message(room))));
            }
            self.turn -= 1;
            if self.turn >= 0 {
                return Ok(Some(Taken::Message(self.forget_message(room))));
            }
            if self.turn <= -REQUESTS_IN_A_ROW {
                self.turn = FORGETS_IN_A_ROW;
            }
        }
        let Some((_, key)) = self.pending.pop_first() else {
            return Ok(None);
        };
        let Some(entry) = self.entries.get_mut(&key) else {
            return Ok(None);
        };
        if entry.len > room {
            // The value of an extended attribute can be larger than any
            // write, and the caller can do something about that.
            let error = match entry.opcode {
                Opcode::Setxattr => Errno::E2BIG,
                _ => Errno::EIO,
            };
            return Ok(self.end(key, Err(error)).map(Taken::TooLarge));
        }
        entry.stage = Stage::Reading;
        let header = InHeader {
            len: entry.len as u32,
            opcode: entry.opcode as u32,
            unique: entry.number.unwrap_or(entry.unique(key)),
            nodeid: entry.node,
            uid: entry.ids.uid,
            gid: entry.ids.gid,
            pid: entry.ids.pid,
            extensions: entry.extensions,
            padding: 0,
        };
        Ok(Some(Taken::Request {
            key,
            header: header.to_bytes(),
            what: entry.what.clone(),
        }))
    }

    fn end_of_reads(&self) -> Errno {
        match self.state {
            State::Dead { told: true } => Errno::ECONNABORTED,
            _ => Errno::ENODEV,
        }
    }

    fn interrupt_message(&self, key: u64) -> Vec<u8> {
        let unique = self
            .entries
            .get(&key)
            .map_or(key, |entry| entry.unique(key));
        message(
            Opcode::Interrupt,
            0,
            unique | INTERRUPT_BIT,
            &InterruptIn { unique }.to_bytes(),
        )
    }

    fn forget_message(&mut self, room: usize) -> Vec<u8> {
        self.last += STEP;
        let unique = self.last;
        if self.session.minor < 16 || self.forgets.len == 1 {
            let forget = self.forgets.pop().unwrap_or_default();
            let nlookup = forget.nlookup;
            let body = ForgetIn { nlookup }.to_bytes();
            return message(Opcode::Forget, forget.nodeid, unique, &body);
        }
        let most = (room - InHeader::SIZE - BatchForgetIn::SIZE) / Forget::SIZE;
        let count = self.forgets.len.min(most).min(FORGETS_AT_ONCE);
        let mut body = BatchForgetIn {
            count: count as u32,
            padding: 0,
        }
        .to_bytes();
        for forget in (0..count).map_while(|_| self.forgets.pop()) {
            forget.put(&mut body);
        }
        message(Opcode::BatchForget, 0, unique, &body)
    }

    /// Goes on after a reader copied a request out, or failed to. Returns
    /// the request if that ended it. Fails if the connection went away
    /// meanwhile; the request is over then.
    pub fn copied(&mut self, key: u64, device: u32, fine: bool) -> Result<Option<Ended<T>>, Errno> {
        let Some(entry) = self.entries.get_mut(&key) else {
            return Err(self.end_of_reads());
        };
        if !fine {
            return Ok(self.end(key, Err(Errno::EIO)));
        }
        if entry.opcode == Opcode::NotifyReply {
            return Ok(self.end(key, Ok(())));
        }
        entry.stage = Stage::Sent(device);
        if entry.interrupted {
            self.ask_to_stop(key);
        }
        Ok(None)
    }

    /// Asks the server to give up a request, whose answer is waited for all
    /// the same.
    pub fn interrupt(&mut self, key: u64) {
        let Some(entry) = self.entries.get_mut(&key) else {
            return;
        };
        entry.interrupted = true;
        if matches!(entry.stage, Stage::Sent(_)) {
            self.ask_to_stop(key);
        }
    }

    /// [`Queue::interrupt`] for every request like `opcode` that the server was
    /// not asked to give up yet.
    pub fn interrupt_all(&mut self, opcode: Opcode) {
        let mut last = 0;
        loop {
            let mut later = self.entries.range(last + 1..);
            let next = later.find(|(_, own)| own.opcode == opcode && !own.interrupted);
            let Some((&key, _)) = next else {
                return;
            };
            self.interrupt(key);
            last = key;
        }
    }

    fn ask_to_stop(&mut self, key: u64) {
        if self.interrupting {
            self.interrupts.insert(key);
        }
    }

    /// Stops waiting for a request. A server that has it hears that nobody
    /// wants the answer.
    pub fn abandon(&mut self, key: u64) -> Abandoned {
        let Some(entry) = self.entries.get(&key) else {
            return Abandoned::Ended;
        };
        if matches!(entry.stage, Stage::Held | Stage::Pending(_)) {
            self.end(key, Err(Errno::EINTR));
            return Abandoned::Unsent;
        }
        if !entry.interrupted {
            self.interrupt(key);
        }
        self.disown(key)
    }

    /// Stops waiting for a request that the server is to get all the same.
    pub fn disown(&mut self, key: u64) -> Abandoned {
        let Some(entry) = self.entries.get_mut(&key) else {
            return Abandoned::Ended;
        };
        if !entry.is_orphan() {
            self.orphans += 1;
        }
        entry.abandoned = true;
        Abandoned::Orphan
    }

    /// Finds the request that a message of `len` bytes, read through
    /// `device`, answers.
    pub fn answer(
        &mut self,
        device: u32,
        header: &OutHeader,
        len: usize,
    ) -> Result<Answer<T>, Errno> {
        let body = len.checked_sub(OutHeader::SIZE).ok_or(Errno::EINVAL)?;
        if header.len as usize != len {
            return Err(Errno::EINVAL);
        }
        let outcome = header.outcome()?;
        let key = header.unique & !(INTERRUPT_BIT | RESEND_BIT);
        let entry = self.entries.get_mut(&key).ok_or(Errno::ENOENT)?;
        if entry.stage != Stage::Sent(device) || header.unique & !INTERRUPT_BIT != entry.unique(key)
        {
            return Err(Errno::ENOENT);
        }
        if header.unique & INTERRUPT_BIT != 0 {
            if body != 0 {
                return Err(Errno::EINVAL);
            }
            self.interrupt_answered(key, outcome);
            return Ok(Answer::Interrupt);
        }
        let fits = match outcome {
            Ok(()) => entry.answer.allows(body),
            Err(_) => body == 0,
        };
        if fits && outcome.is_ok() {
            entry.stage = Stage::Answering;
            let what = entry.what.clone();
            return Ok(Answer::Body { key, what });
        }
        let (outcome, written) = if fits {
            (outcome, Ok(()))
        } else {
            (Err(Errno::EIO), Err(Errno::EINVAL))
        };
        let ended = self.end(key, outcome).ok_or(Errno::ENOENT)?;
        Ok(Answer::Ended { ended, written })
    }

    fn interrupt_answered(&mut self, key: u64, outcome: Result<(), Errno>) {
        match outcome {
            Err(Errno::ENOSYS) => {
                self.interrupting = false;
                self.interrupts.clear();
            }
            Err(Errno::EAGAIN) => self.ask_to_stop(key),
            _ => {}
        }
    }

    /// Ends a request after its answer was copied in, or could not be. Fails
    /// if the connection went away meanwhile; the request is over then.
    pub fn finish(&mut self, key: u64, outcome: Result<(), Failure>) -> Result<Ended<T>, Errno> {
        let ended = self.end(key, Ok(())).ok_or(Errno::ENOENT)?;
        Ok(Ended { outcome, ..ended })
    }

    /// Sends once more what the server has read and not answered. Requests
    /// that were abandoned are lost instead: the server that read them is
    /// gone. Returns that those end.
    pub fn resend(&mut self) -> Ending {
        self.interrupts.clear();
        let mut before = u64::MAX;
        // The last one first, as each goes before all that wait.
        while let Some((&key, entry)) = self
            .entries
            .range_mut(..before)
            .rfind(|(_, entry)| matches!(entry.stage, Stage::Sent(_)))
        {
            before = key;
            if entry.abandoned {
                entry.stage = Stage::Lost;
            } else {
                entry.resent = true;
                self.queue_first(key);
            }
        }
        Ending::Lost
    }

    /// Ends the connection, and with it everything on the way. `told` is
    /// whether it was asked for, which some servers want to know.
    pub fn abort(&mut self, told: bool) -> Ending {
        if !self.is_dead() {
            self.state = State::Dead {
                told: told && self.session.has(flags::ABORT_ERROR),
            };
        }
        Ending::All
    }

    /// Ends the next of the requests that `ending` is about after the number
    /// `last`, which goes on to it. There can be very many, so the caller goes
    /// on with each before it takes the next.
    pub fn end_next(&mut self, ending: Ending, last: &mut u64) -> Option<Ended<T>> {
        let is_one = |entry: &Entry<T>| match ending {
            Ending::All => true,
            Ending::ReadThrough(device) => entry.stage == Stage::Sent(device),
            Ending::Lost => entry.stage == Stage::Lost,
        };
        let mut later = self
            .entries
            .range((Bound::Excluded(*last), Bound::Unbounded));
        let (&key, _) = later.find(|(_, entry)| is_one(entry))?;
        *last = key;
        self.end(key, Err(Errno::ECONNABORTED))
    }

    /// Takes a request out of the queue, wherever it is.
    fn end(&mut self, key: u64, outcome: Result<(), Errno>) -> Option<Ended<T>> {
        let entry = self.entries.remove(&key)?;
        self.heard += 1;
        self.interrupts.remove(&key);
        if let Stage::Pending(place) = entry.stage {
            self.pending.remove(&place);
        }
        self.held.remove(&key);
        let orphan = entry.is_orphan();
        self.orphans -= usize::from(orphan);
        if entry.how.background {
            self.background -= 1;
            self.active -= usize::from(entry.stage != Stage::Held);
            self.release_held();
        }
        Some(Ended {
            what: entry.what,
            orphan,
            outcome: outcome.map_err(Failure::Error),
        })
    }
}

impl<T> Entry<T> {
    fn owed(&self) -> Owed {
        Owed {
            opcode: self.opcode,
            since: Some(self.sent_at),
        }
    }

    fn is_orphan(&self) -> bool {
        self.how.orphan || self.abandoned
    }

    /// The number that the server knows the request by.
    fn unique(&self, key: u64) -> u64 {
        if self.resent {
            key | RESEND_BIT
        } else {
            key
        }
    }
}

fn message(opcode: Opcode, node: u64, unique: u64, body: &[u8]) -> Vec<u8> {
    let header = InHeader {
        len: (InHeader::SIZE + body.len()) as u32,
        opcode: opcode as u32,
        unique,
        nodeid: node,
        ..InHeader::default()
    };
    let mut bytes = header.to_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[cfg(test)]
mod tests {
    use core::iter;

    use super::*;
    use crate::{
        noise::Noise,
        proto::{LkIn, MINOR},
    };

    const ROOM: usize = 1 << 16;
    const CALL: How = How {
        background: false,
        orphan: false,
    };
    const BACKGROUND: How = How {
        background: true,
        orphan: false,
    };

    fn queue() -> (Queue<u32>, u32) {
        let mut queue = Queue::new();
        let device = queue.open_device();
        queue.start(Ok(Session {
            minor: MINOR,
            flags: flags::ABORT_ERROR,
            ..Session::default()
        }));
        (queue, device)
    }

    fn statfs() -> Request {
        Request::statfs(&Session::default(), 1)
    }

    impl Queue<u32> {
        fn put(&mut self, what: u32, how: How) -> u64 {
            self.send(&statfs(), Ids::default(), how, what, 0).unwrap()
        }

        /// Reads the next request to the end, and returns its number.
        fn read(&mut self, device: u32) -> u64 {
            let Some(Taken::Request { key, header, .. }) = self.take(ROOM).unwrap() else {
                panic!("no request");
            };
            assert_eq!(self.copied(key, device, true), Ok(None));
            InHeader::read(&header).unwrap().unique
        }

        /// Reads which request the server is to give up, if it is told that
        /// next.
        fn interrupted(&mut self) -> Option<u64> {
            self.interrupts.first()?;
            let Ok(Some(Taken::Message(bytes))) = self.take(ROOM) else {
                panic!("no interrupt");
            };
            Some(InterruptIn::read(&bytes[InHeader::SIZE..])?.unique)
        }

        fn reply(&mut self, device: u32, unique: u64, error: i32, body: usize) -> Reply {
            let len = OutHeader::SIZE + body;
            let header = OutHeader {
                len: len as u32,
                error,
                unique,
            };
            self.answer(device, &header, len)
        }

        fn end_all(&mut self, ending: Ending) -> Vec<Ended<u32>> {
            let mut last = 0;
            iter::from_fn(|| self.end_next(ending, &mut last)).collect()
        }

        fn check(&self) {
            let count = |pick: &dyn Fn(&Entry<u32>) -> bool| {
                self.entries.values().filter(|entry| pick(entry)).count()
            };
            assert_eq!(self.orphans, count(&|entry| entry.is_orphan()));
            assert_eq!(self.background, count(&|entry| entry.how.background));
            assert_eq!(self.held.len(), count(&|entry| entry.stage == Stage::Held));
            assert_eq!(self.active, self.background - self.held.len());
            let pending = count(&|entry| matches!(entry.stage, Stage::Pending(_)));
            assert_eq!(self.pending.len(), pending);
            for key in &self.interrupts {
                assert!(self.entries.contains_key(key));
            }
        }
    }

    type Reply = Result<Answer<u32>, Errno>;

    fn ended(what: u32, orphan: bool, outcome: Result<(), Errno>) -> Ended<u32> {
        Ended {
            what,
            orphan,
            outcome: outcome.map_err(Failure::Error),
        }
    }

    fn go_on(left: &AtRest, devices: &[u32]) -> Queue<u32> {
        Queue::go_on(left, devices.iter().copied())
    }

    #[test]
    fn another_kernel_goes_on_with_what_was_agreed() {
        let (mut queue, first) = queue();
        let second = queue.open_device();
        queue.close_device(first);
        // The server does not know interrupts.
        let key = queue.put(1, CALL);
        let unique = queue.read(second);
        queue.interrupt(key);
        queue.interrupted();
        queue
            .reply(second, unique | INTERRUPT_BIT, -(Errno::ENOSYS as i32), 0)
            .unwrap();
        queue
            .reply(second, unique, -(Errno::EIO as i32), 0)
            .unwrap();
        queue.set_max_background(3);
        queue.set_congestion_threshold(2);
        let left = queue.at_rest().unwrap();
        assert_eq!(left.life, Life::Serves);
        let mut next = go_on(&left, &[second]);
        assert_eq!(next.at_rest(), Some(left));
        assert_eq!(next.ready(false), Ok(true));
        let limits = (next.max_background(), next.congestion_threshold());
        assert_eq!(limits, (3, 2));
        // No number stands for two requests, nor for two devices.
        assert!(next.put(2, CALL) > key);
        assert!(next.open_device() > second);
        let key = next.entries.keys().next().copied().unwrap();
        let unique = next.read(second);
        next.interrupt(key);
        assert_eq!(next.interrupted(), None);
        next.reply(second, unique, 0, 80).unwrap();
        next.check();
    }

    #[test]
    fn no_kernel_goes_on_with_what_a_server_owes() {
        let mut starting = Queue::<u32>::new();
        starting.open_device();
        assert_eq!(starting.at_rest(), None);
        let (mut queue, device) = queue();
        let key = queue.put(1, CALL);
        assert_eq!(queue.at_rest(), None);
        let unique = queue.read(device);
        assert_eq!(queue.at_rest(), None);
        queue.reply(device, unique, 0, 80).unwrap();
        assert_eq!(queue.at_rest(), None);
        queue.finish(key, Ok(())).unwrap();
        assert!(queue.at_rest().is_some());
        let (nodeid, nlookup) = (2, 1);
        queue.forget(Ticket::default(), Forget { nodeid, nlookup });
        assert_eq!(queue.at_rest(), None);
        assert!(matches!(queue.take(ROOM), Ok(Some(Taken::Message(_)))));
        assert!(queue.at_rest().is_some());
    }

    #[test]
    fn what_is_over_stays_over() {
        let mut refused = Queue::<u32>::new();
        let device = refused.open_device();
        refused.start(Err(Errno::EIO));
        let left = refused.at_rest().unwrap();
        assert_eq!(left.life, Life::Refused);
        let next = go_on(&left, &[device]);
        assert_eq!(next.ready(false), Err(Errno::ECONNREFUSED));
        for told in [false, true] {
            let (mut queue, _) = queue();
            queue.abort(told);
            let left = queue.at_rest().unwrap();
            let mut next = go_on(&left, &[]);
            assert_eq!(next.ready(false), Err(Errno::ENOTCONN));
            assert_eq!(next.take(ROOM), queue.take(ROOM));
            assert_eq!(next.at_rest(), Some(left));
        }
    }

    #[test]
    fn there_and_back() {
        let (mut queue, device) = queue();
        let key = queue.put(7, CALL);
        assert!(queue.is_readable());
        let unique = queue.read(device);
        assert!(!queue.is_readable());
        let answer = queue.reply(device, unique, 0, 80);
        assert_eq!(answer, Ok(Answer::Body { key, what: 7 }));
        // A second answer comes while the first is copied, and after.
        assert_eq!(queue.reply(device, unique, 0, 80), Err(Errno::ENOENT));
        assert_eq!(queue.finish(key, Ok(())), Ok(ended(7, false, Ok(()))));
        assert_eq!(queue.reply(device, unique, 0, 80), Err(Errno::ENOENT));
        assert_eq!(queue.abandon(key), Abandoned::Ended);
        queue.check();
    }

    #[test]
    fn a_disowned_request_still_arrives() {
        let (mut queue, device) = queue();
        let key = queue.put(7, CALL);
        assert_eq!(queue.disown(key), Abandoned::Orphan);
        queue.check();
        assert_eq!(queue.read(device), key);
        queue.reply(device, key, 0, 80).unwrap();
        assert_eq!(queue.finish(key, Ok(())), Ok(ended(7, true, Ok(()))));
        assert_eq!(queue.disown(key), Abandoned::Ended);
        queue.check();
    }

    #[test]
    fn answers_that_do_not_fit() {
        let (mut queue, device) = queue();
        for (error, body) in [(0, 79), (0, 81), (0, 0), (-2, 1)] {
            queue.put(1, CALL);
            let unique = queue.read(device);
            let end = Answer::Ended {
                ended: ended(1, false, Err(Errno::EIO)),
                written: Err(Errno::EINVAL),
            };
            assert_eq!(queue.reply(device, unique, error, body), Ok(end));
        }
        queue.put(1, CALL);
        let unique = queue.read(device);
        assert_eq!(queue.reply(device, unique, 5, 0), Err(Errno::EINVAL));
        let short = OutHeader {
            len: 15,
            error: 0,
            unique,
        };
        assert_eq!(queue.answer(device, &short, 15), Err(Errno::EINVAL));
        assert_eq!(queue.answer(device, &short, 16), Err(Errno::EINVAL));
        let end = Answer::Ended {
            ended: ended(1, false, Err(Errno::ENOENT)),
            written: Ok(()),
        };
        assert_eq!(queue.reply(device, unique, -2, 0), Ok(end));
    }

    #[test]
    fn numbers_that_were_never_given() {
        let (mut queue, device) = queue();
        let other = queue.open_device();
        let key = queue.put(1, CALL);
        assert_eq!(queue.reply(device, key, 0, 80), Err(Errno::ENOENT));
        let unique = queue.read(device);
        for wrong in [0, unique + 2, unique | RESEND_BIT, u64::MAX] {
            assert_eq!(queue.reply(device, wrong, 0, 80), Err(Errno::ENOENT));
        }
        assert_eq!(queue.reply(other, unique, 0, 80), Err(Errno::ENOENT));
        assert!(queue.reply(device, unique, 0, 80).is_ok());
    }

    #[test]
    fn what_a_server_owes() {
        let (mut queue, device) = queue();
        assert_eq!(queue.owes(), None);
        let mut last = queue.moves();
        let mut moves = |queue: &Queue<u32>| {
            let has_moved = queue.moves() != last;
            last = queue.moves();
            has_moved
        };
        queue.put(1, CALL);
        assert!(moves(&queue));
        let owed = queue.owes().unwrap();
        assert_eq!((owed.opcode, owed.since), (Opcode::Statfs, Some(0)));
        let unique = queue.read(device);
        assert!(moves(&queue));
        // A reader that finds nothing does nothing.
        assert_eq!(queue.take(ROOM), Ok(None));
        assert!(!moves(&queue) && queue.owes().is_some());
        assert!(queue.reply(device, unique, -5, 0).is_ok());
        assert!(moves(&queue));
        assert_eq!(queue.owes(), None);

        queue.forget(Ticket::default(), Forget::default());
        let forget = queue.owes().unwrap();
        assert_eq!((forget.opcode, forget.since), (Opcode::Forget, None));
        assert!(matches!(queue.take(ROOM), Ok(Some(Taken::Message(_)))));
        assert!(moves(&queue));
        assert_eq!(queue.owes(), None);

        queue.put(2, CALL);
        queue.abort(false);
        assert_eq!(queue.owes(), None);
    }

    #[test]
    fn a_killed_caller_leaves_an_orphan() {
        let (mut queue, device) = queue();
        let unsent = queue.put(1, CALL);
        assert_eq!(queue.abandon(unsent), Abandoned::Unsent);
        assert!(!queue.is_readable());

        let key = queue.put(2, CALL);
        let unique = queue.read(device);
        assert_eq!(queue.abandon(key), Abandoned::Orphan);
        assert_eq!(queue.interrupted(), Some(unique));
        assert_eq!(queue.abandon(key), Abandoned::Orphan);
        assert_eq!(queue.interrupted(), None);
        queue.check();
        assert_eq!(queue.waiting(), 1);
        assert!(queue.reply(device, unique, 0, 80).is_ok());
        assert_eq!(queue.finish(key, Ok(())), Ok(ended(2, true, Ok(()))));
        queue.check();
    }

    #[test]
    fn a_killed_caller_asks_the_server_to_stop() {
        let (mut queue, device) = queue();
        // While a reader copies the request, after the server has it, and after
        // it heard of another signal.
        let reading = queue.put(1, CALL);
        let Some(Taken::Request { .. }) = queue.take(ROOM).unwrap() else {
            panic!("no request");
        };
        assert_eq!(queue.abandon(reading), Abandoned::Orphan);
        assert_eq!(queue.interrupted(), None);
        assert_eq!(queue.copied(reading, device, true), Ok(None));
        assert_eq!(queue.interrupted(), Some(reading));

        let told = queue.put(2, CALL);
        let unique = queue.read(device);
        queue.interrupt(told);
        assert_eq!(queue.interrupted(), Some(unique));
        assert_eq!(queue.abandon(told), Abandoned::Orphan);
        assert_eq!(queue.interrupted(), None);

        // What the server is to do all the same is not taken back.
        let stays = queue.put(3, CALL);
        queue.read(device);
        assert_eq!(queue.disown(stays), Abandoned::Orphan);
        assert_eq!(queue.interrupted(), None);
    }

    #[test]
    fn a_caller_killed_while_the_answer_is_copied() {
        let (mut queue, device) = queue();
        let key = queue.put(2, CALL);
        let unique = queue.read(device);
        assert!(queue.reply(device, unique, 0, 80).is_ok());
        assert_eq!(queue.abandon(key), Abandoned::Orphan);
        assert!(queue.finish(key, Ok(())).unwrap().orphan);
    }

    #[test]
    fn too_many_orphans_hold_new_requests_back() {
        let (mut queue, device) = queue();
        let mut last = 0;
        for _ in 0..MAX_ORPHANS {
            assert_eq!(queue.ready(false), Ok(true));
            let key = queue.put(0, CALL);
            last = queue.read(device);
            queue.abandon(key);
            assert_eq!(queue.interrupted(), Some(last));
        }
        assert_eq!(queue.ready(false), Ok(false));
        assert!(queue.reply(device, last, -5, 0).is_ok());
        assert_eq!(queue.ready(false), Ok(true));
    }

    #[test]
    fn interrupts() {
        let (mut queue, device) = queue();
        // Asked for before the server has the request, and after.
        let late = queue.put(2, CALL);
        let second = queue.read(device);
        let early = queue.put(1, CALL);
        queue.interrupt(early);
        assert!(queue.interrupts.is_empty());
        let first = queue.read(device);
        queue.interrupt(late);
        queue.interrupt(late);
        // The oldest request goes first.
        for unique in [second, first] {
            let Some(Taken::Message(bytes)) = queue.take(ROOM).unwrap() else {
                panic!("no interrupt");
            };
            let header = InHeader::read(&bytes).unwrap();
            assert_eq!(header.opcode, Opcode::Interrupt as u32);
            assert_eq!(header.unique, unique | 1);
            assert_eq!(InterruptIn::read(&bytes[40..]).unwrap().unique, unique);
        }
        assert_eq!(queue.take(ROOM), Ok(None));
        // The server did not know the request yet, and wants to hear again.
        let answer = queue.reply(device, first | 1, -11, 0);
        assert_eq!(answer, Ok(Answer::Interrupt));
        assert!(queue.is_readable());
        assert_eq!(queue.reply(device, first | 1, 0, 8), Err(Errno::EINVAL));
        // One that does not know interrupts hears of none again.
        assert!(queue.reply(device, first | 1, -38, 0).is_ok());
        queue.interrupt(late);
        assert!(!queue.is_readable());
    }

    #[test]
    fn requests_of_one_kind_are_interrupted_once() {
        let (mut queue, device) = queue();
        let lock = |queue: &mut Queue<u32>| {
            let request = Request::set_lock(1, LkIn::default(), true);
            let key = queue.send(&request, Ids::default(), CALL, 1, 0).unwrap();
            (key, queue.read(device))
        };
        let (first, second) = (lock(&mut queue), lock(&mut queue));
        queue.put(1, CALL);
        let other = queue.read(device);
        assert_eq!(queue.owes_soon().unwrap().opcode, Opcode::Statfs);
        assert!(queue.reply(device, other, -5, 0).is_ok());
        queue.interrupt_all(Opcode::Setlkw);
        assert_eq!(queue.interrupted(), Some(first.1));
        assert_eq!(queue.interrupted(), Some(second.1));
        queue.interrupt_all(Opcode::Setlkw);
        assert!(!queue.is_readable());
        // It owes them from then on, and any other request from the start.
        for unique in [first.1, second.1] {
            assert_eq!(queue.owes_soon().unwrap().opcode, Opcode::Setlkw);
            assert!(queue.reply(device, unique, -4, 0).is_ok());
        }
        assert_eq!(queue.owes_soon(), None);
        // One that comes later is asked for, and the others are not again.
        let third = lock(&mut queue);
        assert!(queue.owes_soon().is_none() && queue.owes().is_some());
        queue.interrupt_all(Opcode::Setlkw);
        assert_eq!(queue.interrupted(), Some(third.1));
        assert!(!queue.is_readable());
    }

    #[test]
    fn an_answer_takes_its_interrupt_along() {
        let (mut queue, device) = queue();
        for error in [0, -4] {
            let key = queue.put(1, CALL);
            let unique = queue.read(device);
            queue.interrupt(key);
            let body = if error == 0 { 80 } else { 0 };
            assert!(queue.reply(device, unique, error, body).is_ok());
            let _ = queue.finish(key, Ok(()));
            assert!(!queue.is_readable());
        }
    }

    #[test]
    fn background_requests_wait_for_each_other() {
        let (mut queue, device) = queue();
        queue.set_max_background(2);
        let keys: Vec<u64> = (0..3).map(|what| queue.put(what, BACKGROUND)).collect();
        assert_eq!(queue.ready(true), Ok(false));
        assert_eq!(queue.ready(false), Ok(true));
        let first = queue.read(device);
        queue.read(device);
        assert!(!queue.is_readable());
        assert!(queue.reply(device, first, -5, 0).is_ok());
        assert_eq!(queue.read(device), keys[2]);
        queue.check();
        let held = queue.put(3, BACKGROUND);
        assert_eq!(queue.abandon(held), Abandoned::Unsent);
        queue.check();
        assert!(queue.has_background());
        for key in &keys[1..] {
            assert!(queue.reply(device, *key, 0, 0).is_ok());
        }
        assert!(!queue.has_background());
    }

    #[test]
    fn forgets_go_in_batches_and_in_turn() {
        let (mut queue, device) = queue();
        for nodeid in 0..5 {
            queue.forget(Ticket::default(), Forget { nodeid, nlookup: 1 });
        }
        let Some(Taken::Message(bytes)) = queue.take(ROOM).unwrap() else {
            panic!("no forgets");
        };
        assert_eq!(bytes.len(), 40 + 8 + 5 * 16);
        assert_eq!(InHeader::read(&bytes).unwrap().len as usize, bytes.len());

        // Neither forgets nor requests starve the other.
        let mut kinds = [0; 2];
        for _ in 0..100 {
            queue.forget(Ticket::default(), Forget::default());
            queue.put(0, CALL);
            match queue.take(ROOM).unwrap().unwrap() {
                Taken::Message(_) => kinds[0] += 1,
                Taken::Request { key, .. } => {
                    kinds[1] += 1;
                    queue.copied(key, device, true).unwrap();
                }
                Taken::TooLarge(_) => panic!("too large"),
            }
        }
        assert!(kinds.iter().all(|&count| count > 20), "{kinds:?}");
    }

    #[test]
    fn forgets_with_nothing_else_to_read_take_no_turns() {
        let (mut queue, device) = queue();
        let forgets_before_a_request = |queue: &mut Queue<u32>| {
            queue.put(0, CALL);
            for count in 0.. {
                queue.forget(Ticket::default(), Forget::default());
                if let Some(Taken::Request { key, .. }) = queue.take(ROOM).unwrap() {
                    queue.copied(key, device, true).unwrap();
                    return count;
                }
            }
            unreachable!()
        };
        let fresh = forgets_before_a_request(&mut queue);
        let (mut queue, _) = self::queue();
        for _ in 0..500 {
            queue.forget(Ticket::default(), Forget::default());
            assert!(matches!(queue.take(ROOM), Ok(Some(Taken::Message(_)))));
        }
        assert_eq!(forgets_before_a_request(&mut queue), fresh);
    }

    #[test]
    fn a_million_forgets() {
        let (mut queue, _) = queue();
        for nodeid in 0..1_000_000 {
            queue.forget(Ticket::default(), Forget { nodeid, nlookup: 1 });
        }
        let Some(Taken::Message(bytes)) = queue.take(1 << 20).unwrap() else {
            panic!("no forgets");
        };
        assert_eq!(bytes.len(), 48 + FORGETS_AT_ONCE * 16);
        assert!(queue.leftover_forgets().is_empty());
        queue.abort(false);
        assert_eq!(queue.leftover_forgets().len, 1_000_000 - FORGETS_AT_ONCE);
        queue.forget(Ticket::default(), Forget::default());
        assert!(queue.forgets.is_empty());
    }

    #[test]
    fn many_callers_killed_at_once() {
        let (mut queue, _) = queue();
        let keys: Vec<u64> = (0..20_000)
            .map(|what| queue.put(what, if what % 2 == 0 { CALL } else { BACKGROUND }))
            .collect();
        let start = std::time::Instant::now();
        for at in 0..keys.len() {
            let key = keys[(at + keys.len() / 2) % keys.len()];
            assert_eq!(queue.abandon(key), Abandoned::Unsent);
        }
        println!("20000 callers killed in {:?}", start.elapsed());
        queue.check();
        assert_eq!((queue.waiting(), queue.is_readable()), (0, false));
    }

    #[test]
    fn old_servers_get_one_forget_at_a_time() {
        let mut queue: Queue<u32> = Queue::new();
        queue.start(Ok(Session {
            minor: 15,
            ..Session::default()
        }));
        for nodeid in 1..3 {
            queue.forget(Ticket::default(), Forget { nodeid, nlookup: 4 });
        }
        for node in [2, 1] {
            let Some(Taken::Message(bytes)) = queue.take(ROOM).unwrap() else {
                panic!("no forget");
            };
            let header = InHeader::read(&bytes).unwrap();
            assert_eq!((header.opcode, header.nodeid), (2, node));
        }
    }

    #[test]
    fn readers_with_too_little_room() {
        let (mut queue, _) = queue();
        assert_eq!(queue.take(MIN_READ - 1), Err(Errno::EINVAL));
        let set = crate::proto::SetxattrIn {
            size: 60000,
            ..Default::default()
        };
        let large = Request::setxattr(&Session::default(), 1, b"user.a", set).unwrap();
        queue.send(&large, Ids::default(), CALL, 1, 0).unwrap();
        queue.put(2, CALL);
        let end = Taken::TooLarge(ended(1, false, Err(Errno::E2BIG)));
        assert_eq!(queue.take(MIN_READ), Ok(Some(end)));
        assert!(matches!(
            queue.take(MIN_READ),
            Ok(Some(Taken::Request { what: 2, .. }))
        ));
    }

    #[test]
    fn a_failed_copy_ends_the_request() {
        let (mut queue, device) = queue();
        queue.put(1, CALL);
        let Ok(Some(Taken::Request { key, .. })) = queue.take(ROOM) else {
            panic!("no request");
        };
        let end = ended(1, false, Err(Errno::EIO));
        assert_eq!(queue.copied(key, device, false), Ok(Some(end)));
        assert_eq!(queue.waiting(), 0);
    }

    #[test]
    fn the_end_of_the_connection() {
        let (mut queue, device) = queue();
        queue.put(1, CALL);
        queue.put(2, CALL);
        queue.read(device);
        let Ok(Some(Taken::Request { key, .. })) = queue.take(ROOM) else {
            panic!("no request");
        };
        queue.put(3, BACKGROUND);
        let ending = queue.abort(true);
        let ends = queue.end_all(ending);
        assert_eq!(ends.len(), 3);
        for end in ends {
            assert_eq!(end.outcome, Err(Failure::Error(Errno::ECONNABORTED)));
        }
        queue.check();
        let aborted = Err(Errno::ECONNABORTED);
        assert_eq!(queue.copied(key, device, true), aborted);
        assert_eq!(queue.take(ROOM), Err(Errno::ECONNABORTED));
        assert_eq!(queue.ready(false), Err(Errno::ENOTCONN));
        let late = queue.send(&statfs(), Ids::default(), CALL, 1, 0);
        assert_eq!(late, Err(Errno::ENOTCONN));
        assert!(queue.is_readable() && queue.waiting() == 0);
    }

    #[test]
    fn the_last_device_takes_the_connection_along() {
        let (mut queue, first) = queue();
        let second = queue.open_device();
        queue.put(1, CALL);
        queue.put(2, CALL);
        queue.read(first);
        queue.read(second);
        let ending = queue.close_device(first);
        assert_eq!(queue.end_all(ending).len(), 1);
        assert!(!queue.is_dead());
        let ending = queue.close_device(second);
        assert_eq!(queue.end_all(ending).len(), 1);
        assert!(queue.is_dead());
        assert_eq!(queue.take(ROOM), Err(Errno::ENODEV));
    }

    #[test]
    fn a_new_server_gets_the_requests_of_the_old_one() {
        let (mut queue, device) = queue();
        let keys: Vec<u64> = (0..3).map(|what| queue.put(what, CALL)).collect();
        let old: Vec<u64> = (0..2).map(|_| queue.read(device)).collect();
        queue.abandon(keys[1]);
        let ending = queue.resend();
        assert_eq!(queue.reply(device, old[1], 0, 80), Err(Errno::ENOENT));
        let ends = queue.end_all(ending);
        assert_eq!(ends, [ended(1, true, Err(Errno::ECONNABORTED))]);
        assert_eq!(queue.read(device), old[0] | RESEND_BIT);
        assert_eq!(queue.reply(device, old[0], 0, 80), Err(Errno::ENOENT));
        let answer = queue.reply(device, old[0] | RESEND_BIT, 0, 80);
        assert!(matches!(answer, Ok(Answer::Body { what: 0, .. })));
        assert_eq!(queue.read(device), keys[2]);
        queue.check();
    }

    #[test]
    fn a_new_server_hears_of_what_nobody_waited_for() {
        let (mut queue, device) = queue();
        let how = How {
            background: true,
            orphan: true,
        };
        queue.put(1, how);
        let old = queue.read(device);
        let ending = queue.resend();
        assert!(queue.end_all(ending).is_empty());
        assert_eq!(queue.read(device), old | RESEND_BIT);
        queue.check();
    }

    #[test]
    fn a_server_that_refuses() {
        let mut queue: Queue<u32> = Queue::new();
        assert_eq!(queue.ready(false), Ok(false));
        queue.start(Err(Errno::EPROTO));
        assert_eq!(queue.ready(false), Err(Errno::ECONNREFUSED));
    }

    #[test]
    fn requests_expire() {
        let (mut queue, _) = queue();
        queue.put(1, CALL);
        assert!(!queue.is_expired(u64::MAX));
        queue.session.timeout = 15;
        assert!(!queue.is_expired(14_999_999_999));
        assert!(queue.is_expired(15_000_000_000));
    }

    #[test]
    fn what_the_server_asked_for_has_its_number() {
        let (mut queue, device) = queue();
        let request = Request::retrieved(3, 0, 0);
        queue.send_retrieved(&request, 99, 5, 0).unwrap();
        let Ok(Some(Taken::Request { key, header, .. })) = queue.take(ROOM) else {
            panic!("no request");
        };
        assert_eq!(InHeader::read(&header).unwrap().unique, 99);
        let end = queue.copied(key, device, true);
        assert_eq!(end, Ok(Some(ended(5, true, Ok(())))));
        queue.check();
        for _ in 0..MAX_ORPHANS {
            queue.send_retrieved(&request, 99, 5, 0).unwrap();
        }
        let more = queue.send_retrieved(&request, 99, 5, 0);
        assert_eq!(more, Err(Errno::ENOMEM));
    }

    /// Everything that can happen in any order: no request is lost, and
    /// none ends twice.
    #[test]
    fn noise_loses_nothing() {
        for seed in 0..200 {
            let mut noise = Noise::new(seed);
            let (mut queue, first) = queue();
            let mut devices = vec![first];
            let mut over = Vec::new();
            let mut sent = 0;
            let mut reading = Vec::new();
            let mut answering = Vec::new();
            for _ in 0..500 {
                let device = devices[noise.below(devices.len())];
                let mut number = noise.next() % (queue.last + 4);
                if noise.below(8) == 0 {
                    number |= RESEND_BIT;
                }
                let mut ends = Vec::new();
                match noise.below(14) {
                    0..=3 => {
                        let how = How {
                            background: noise.below(2) == 0,
                            orphan: noise.below(8) == 0,
                        };
                        if queue.send(&statfs(), Ids::default(), how, sent, 0).is_ok() {
                            sent += 1;
                        }
                    }
                    4..=6 => match queue.take(ROOM) {
                        Ok(Some(Taken::Request { key, .. })) => reading.push((key, device)),
                        Ok(Some(Taken::TooLarge(end))) => ends.push(end),
                        _ => {}
                    },
                    7 if !reading.is_empty() => {
                        let (key, device) = reading.swap_remove(noise.below(reading.len()));
                        if let Ok(end) = queue.copied(key, device, noise.below(8) != 0) {
                            ends.extend(end);
                        }
                    }
                    8 | 9 => {
                        let error = [0, 0, -4, -11, 7][noise.below(5)];
                        let body = [0, 80, 81][noise.below(3)];
                        match queue.reply(device, number, error, body) {
                            Ok(Answer::Body { key, .. }) => answering.push(key),
                            Ok(Answer::Ended { ended, .. }) => ends.push(ended),
                            _ => {}
                        }
                    }
                    10 if !answering.is_empty() => {
                        let key = answering.swap_remove(noise.below(answering.len()));
                        let outcome = [Ok(()), Err(Failure::Unstored)][noise.below(2)];
                        ends.extend(queue.finish(key, outcome));
                    }
                    11 => {
                        let what = queue.entries.get(&number).map(|entry| entry.what);
                        if queue.abandon(number) == Abandoned::Unsent {
                            over.extend(what);
                        }
                        queue.interrupt(number);
                    }
                    12 => match noise.below(6) {
                        0 => {
                            let ending = queue.resend();
                            ends = queue.end_all(ending);
                        }
                        1 => queue.set_max_background(noise.below(4) as u32),
                        _ => queue.forget(Ticket::default(), Forget::default()),
                    },
                    13 => {
                        if noise.below(2) == 0 {
                            devices.push(queue.open_device());
                        } else if devices.len() > 1 {
                            let at = noise.below(devices.len());
                            let gone = devices.swap_remove(at);
                            // A device cannot close while it is read.
                            if reading.iter().any(|&(_, device)| device == gone) {
                                devices.push(gone);
                            } else {
                                let ending = queue.close_device(gone);
                                ends = queue.end_all(ending);
                            }
                        }
                    }
                    _ => {}
                }
                over.extend(ends.into_iter().map(|end| end.what));
                queue.check();
                assert_eq!(over.len() + queue.waiting(), sent as usize);
            }
            let ending = queue.abort(false);
            over.extend(queue.end_all(ending).into_iter().map(|end| end.what));
            over.sort_unstable();
            assert_eq!(over, (0..sent).collect::<Vec<u32>>());
        }
    }
}
