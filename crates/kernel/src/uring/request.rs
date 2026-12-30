//! Requests that are not over in the call that submits them, and what they
//! wait for.
//!
//! Whoever sets [`OWNED`] in a request's state has it to itself: it makes the
//! request again, ends it, or lets go of it. What a request waits for sets
//! [`CALLED`] as well, so that an owner which is about to let go sees that it
//! has to look once more. A cancellation sets [`CANCELLED`], and ends the
//! request itself if nobody has it.

use alloc::{
    collections::{BTreeSet, VecDeque},
    sync::Arc,
    vec::Vec,
};
use core::{
    cell::Cell,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering},
};

use abi::{uring::*, Errno};
use cred::Cred;
use uring::cancel::Known;
use vfs::{Arrival, PollEvents, PollHead, WatchPlace, Watcher};

use super::{
    completion::Completion,
    ops::{Action, Context, Flow, Outcome, Stage},
    resources::FileRef,
    submit::Entry,
    Nature, Result, Ring, Room,
};
use crate::{
    poll::BY_RING,
    process::{
        acting_as, current,
        work::{self, By, DropInTask, Expected, Work},
        workers::{Class, Identity, Job, Ticket, Withdrawal, WAITING_BYTES},
    },
    sched::{
        self,
        timer::{self, Expiry, TimerKey},
        Task,
    },
    sync::IrqSpinLock,
    syscall::direct::Direct,
    time,
};

/// Somebody has the request.
const OWNED: u32 = 1 << 0;
/// What it waits for may have come since the owner looked.
const CALLED: u32 = 1 << 1;
const CANCELLED: u32 = 1 << 2;

/// The ticket of a request that is no job.
const NO_TICKET: u64 = u64::MAX;

/// What a request is known by.
#[derive(Clone)]
pub(super) struct Name {
    pub user_data: u64,
    pub op: Op,
    pub flags: u8,
}

impl Name {
    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// The requests of a ring that are not over, each at a place of its own.
#[derive(Default)]
pub(super) struct Pending {
    places: Vec<Option<Arc<Request>>>,
    free: Vec<u32>,
    /// The places by the user data of their requests.
    names: BTreeSet<(u64, u32)>,
}

impl Pending {
    pub fn len(&self) -> usize {
        self.places.len() - self.free.len()
    }

    fn insert(&mut self, request: Arc<Request>) {
        let at = self.free.pop().unwrap_or_else(|| {
            self.places.push(None);
            self.places.len() as u32 - 1
        });
        request.place.store(at, Ordering::Relaxed);
        self.names.insert(request.named(at));
        self.places[at as usize] = Some(request);
    }

    fn remove(&mut self, request: &Request) -> Option<Arc<Request>> {
        let at = request.place.load(Ordering::Relaxed);
        self.names.remove(&request.named(at));
        self.free.push(at);
        self.places[at as usize].take()
    }

    /// The place of the first request that `is_meant`, from the place `from`
    /// on.
    pub fn first_from(&self, from: usize, is_meant: impl Fn(&Request) -> bool) -> Option<usize> {
        let mut places = self.places.iter().enumerate().skip(from);
        places.find_map(|(at, one)| one.as_deref().is_some_and(&is_meant).then_some(at))
    }

    /// The requests with this user data, or all of them.
    pub fn named(&self, user_data: Option<u64>) -> impl Iterator<Item = &Arc<Request>> {
        let named = user_data.map(|name| self.names.range((name, 0)..=(name, u32::MAX)));
        let all = match user_data {
            Some(_) => &[][..],
            None => &self.places[..],
        };
        let named = named.into_iter().flatten();
        let named = named.filter_map(|&(_, at)| self.places[at as usize].as_ref());
        named.chain(all.iter().flatten())
    }
}

/// What a request waits for. No operation gets from a page or a worker to a
/// wait for its file: only one on a file with offsets waits for a page, and a
/// worker ends what it is given or leaves it to the disk. All the same each
/// wait says what it is for, as a thread rests only after some of them
/// ([`Request::ends_by_itself`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Waits {
    /// Nothing yet, or something that calls it: a file, a futex.
    Call,
    /// A page of its file, which calls it as well.
    Page,
    Disk,
    Timer,
    Worker,
}

/// What only the owner of a request touches.
pub(super) struct Body {
    pub action: Action,
    file: Option<FileRef>,
    /// The requests linked after it.
    rest: VecDeque<Entry>,
    /// The timeout linked to it.
    guard: Option<Arc<Request>>,
    direct: Option<(Direct, Expected)>,
    /// What it waits for its file to announce. Which head that is may depend
    /// on the thread that asks, so it is kept.
    watched: Option<(Arc<dyn PollHead>, PollEvents)>,
    /// How it ended, when another thread has to say so.
    outcome: Option<Outcome>,
    /// For what the action holds.
    _room: Option<Room>,
}

pub struct Request {
    ring: Arc<Ring>,
    owner: Arc<Task>,
    op: Op,
    flags: u8,
    user_data: AtomicU64,
    cred: Option<DropInTask<Arc<Cred>>>,
    /// Where its open file lies, which tells it from every other.
    file: Option<usize>,
    on_ring: bool,
    place: AtomicU32,
    state: AtomicU32,
    waits: AtomicU8,
    /// Its number among the jobs, once it is one.
    ticket: AtomicU64,
    /// A ring has called it.
    is_echo: AtomicBool,
    /// Its thread ends, so what it waits for calls the kernel's.
    is_orphan: AtomicBool,
    body: IrqSpinLock<Option<Body>>,
    /// Among the watchers of its file.
    watch_place: WatchPlace,
    /// Where it is while it is left for a thread.
    work_place: work::Place,
    timer: IrqSpinLock<Option<TimerKey>>,
    /// The bytes that it has of the ring's stock.
    room: u64,
}

impl Drop for Request {
    fn drop(&mut self) {
        self.ring.stock.give(self.room);
    }
}

impl Ring {
    /// Keeps a request that has to wait first, as `flow` says, with what is
    /// linked to it.
    pub(super) fn keep(
        self: &Arc<Self>,
        entry: Entry,
        file: Option<FileRef>,
        (mut rest, guard): (VecDeque<Entry>, Option<Entry>),
        flow: Flow,
    ) {
        rest.shrink_to_fit();
        self.hold(1 + rest.len() as u32);
        let most = 16384 + 4 * self.layout.cq_entries as usize;
        let bytes = size_of::<Request>() as u64 + WAITING_BYTES + Entry::bytes(rest.len());
        let room = match self.pending.lock().len() < most {
            true => self.stock.take(bytes),
            false => Err(Errno::EAGAIN),
        };
        let bytes = room.map_or(0, |()| bytes);
        let request = Request::new(self, entry.name, entry.cred, file.as_ref(), bytes);
        let guard = guard.map(|guard| self.guard(&request, guard));
        let Ok(action) = entry.action else {
            unreachable!("one that cannot be made has not to wait");
        };
        let body = Body {
            action,
            file,
            rest,
            guard,
            direct: None,
            watched: None,
            outcome: None,
            _room: entry.room,
        };
        if let Err(refusal) = room {
            return request.conclude(body, Outcome::error(refusal));
        }
        request.go_on(body, Some(flow));
        // Whoever closed the ring meanwhile did not find it.
        if self.is_closed.load(Ordering::Acquire) {
            let _ = request.cancel();
        }
    }

    /// Starts the timeout `entry` that is linked to `head`.
    fn guard(self: &Arc<Self>, head: &Arc<Request>, entry: Entry) -> Arc<Request> {
        self.hold(1);
        let request = Request::new(self, entry.name, None, None, 0);
        let action = match entry.action {
            Ok(Action::Timeout(timeout)) => Action::Timeout(timeout.for_head(head)),
            _ => unreachable!("only a timeout guards a request"),
        };
        let body = Body {
            action,
            file: None,
            rest: VecDeque::new(),
            guard: None,
            direct: None,
            watched: None,
            outcome: None,
            _room: None,
        };
        request.go_on(body, None);
        request
    }
}

impl Request {
    /// A request of the calling thread's, which has it.
    fn new(
        ring: &Arc<Ring>,
        name: Name,
        cred: Option<Arc<Cred>>,
        file: Option<&FileRef>,
        room: u64,
    ) -> Arc<Request> {
        let request = Arc::new(Request {
            ring: ring.clone(),
            owner: sched::current(),
            op: name.op,
            flags: name.flags,
            user_data: AtomicU64::new(name.user_data),
            cred: cred.map(Into::into),
            file: file.map(|file| file.id()),
            on_ring: file.is_some_and(|file| super::is_ring(file)),
            place: AtomicU32::new(0),
            state: AtomicU32::new(OWNED),
            waits: AtomicU8::new(Waits::Call as u8),
            ticket: AtomicU64::new(NO_TICKET),
            is_echo: AtomicBool::new(false),
            is_orphan: AtomicBool::new(false),
            body: IrqSpinLock::new(None),
            watch_place: WatchPlace::new(),
            work_place: work::Place::new(),
            timer: IrqSpinLock::new(None),
            room,
        });
        ring.pending.lock().insert(request.clone());
        request
    }

    /// Its entry in [`Pending::names`].
    fn named(&self, place: u32) -> (u64, u32) {
        (self.user_data.load(Ordering::Relaxed), place)
    }

    pub fn owner(&self) -> &Arc<Task> {
        &self.owner
    }

    /// Whether the file it works on is a ring.
    pub fn is_on_ring(&self) -> bool {
        self.on_ring
    }

    pub(super) fn op(&self) -> Op {
        self.op
    }

    fn name(&self) -> Name {
        Name {
            user_data: self.user_data.load(Ordering::Relaxed),
            op: self.op,
            flags: self.flags,
        }
    }

    pub(super) fn known(&self) -> Known {
        Known {
            user_data: self.user_data.load(Ordering::Relaxed),
            op: self.op as u8,
            file: self.file,
        }
    }

    pub(super) fn rename(&self, user_data: u64) {
        let mut pending = self.ring.pending.lock();
        let at = self.place.load(Ordering::Relaxed);
        let was_there = pending.names.remove(&self.named(at));
        self.user_data.store(user_data, Ordering::Relaxed);
        // It may have ended.
        if was_there {
            pending.names.insert(self.named(at));
        }
    }

    fn waits_for(&self, waits: Waits) -> bool {
        self.waits.load(Ordering::Acquire) == waits as u8
    }

    /// Whether it is over soon without a program or another machine doing
    /// anything, but for a server of files: a disk or a page is on its way, or
    /// a worker is at it that waits for nothing else.
    pub(super) fn ends_by_itself(&self) -> bool {
        match self.waits.load(Ordering::Acquire) {
            waits if waits == Waits::Page as u8 || waits == Waits::Disk as u8 => true,
            waits if waits == Waits::Worker as u8 => {
                let number = self.ticket.load(Ordering::Acquire);
                number != NO_TICKET && Ticket::of(number).is_of(Class::Bounded)
            }
            _ => false,
        }
    }

    fn set_waits(&self, waits: Waits) {
        self.waits.store(waits as u8, Ordering::Release);
    }

    /// Has the request look again at what it waits for. May be called from an
    /// interrupt handler.
    pub(super) fn call(self: Arc<Self>) {
        // Whoever has it looks once more before it lets go.
        if self.state.fetch_or(OWNED | CALLED, Ordering::AcqRel) & OWNED == 0 {
            self.leave();
        }
    }

    /// Takes the request if nobody has it and nothing called it.
    pub(super) fn seize(&self) -> Option<Body> {
        self.state
            .compare_exchange(0, OWNED, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| self.take_body())
    }

    fn take_body(&self) -> Body {
        let body = self.body.lock().take();
        body.expect("whoever lets go of a request puts its body back")
    }

    /// Leaves the request, which the caller has, for its thread.
    fn leave(self: Arc<Self>) {
        if self.is_orphan.load(Ordering::Relaxed) {
            return work::orphan(self);
        }
        let linked = IOSQE_IO_LINK | IOSQE_IO_HARDLINK | IOSQE_CQE_SKIP_SUCCESS;
        let nature = Nature {
            is_plain: self.is_transfer() && self.flags & linked == 0,
            file: self.file,
        };
        let (ring, owner) = (self.ring.clone(), self.owner.clone());
        ring.leave(&owner, self, nature);
    }

    /// Makes the request, or first waits for what `flow` says, until it is
    /// over or somebody else will go on. The caller has it and is its thread.
    pub(super) fn go_on(self: &Arc<Self>, mut body: Body, mut flow: Option<Flow>) {
        // Of the last page that was there although a try found it missing.
        let mut found = None;
        loop {
            // What comes from here on calls again.
            let state = self.state.fetch_and(!CALLED, Ordering::AcqRel);
            if state & CANCELLED != 0 {
                return self.conclude(body, Outcome::error(Errno::ECANCELED));
            }
            let flow = match flow.take() {
                Some(flow) => flow,
                None => self.make(&mut body, Stage::Again),
            };
            match flow {
                Flow::Done(outcome) => return self.conclude(body, outcome),
                Flow::Ready(events) => {
                    self.set_waits(Waits::Call);
                    match self.watch(&mut body, events) {
                        // What came before it began to watch called nobody.
                        Some(true) => continue,
                        Some(false) => {}
                        None => return self.hand_in(body, Class::Unbounded),
                    }
                }
                Flow::Arrival(offset) => {
                    let watcher: Arc<dyn Watcher> = self.clone();
                    let path = body.file.as_ref().and_then(|file| file.path());
                    let path = path.expect("a file with pages has a path");
                    self.set_waits(Waits::Page);
                    match path.inode().arrival(offset as u64, &watcher) {
                        Arrival::Here if found != Some(offset) => {
                            found = Some(offset);
                            continue;
                        }
                        Arrival::Coming => {}
                        // If the page is here, a try would wait for something
                        // else: a server may have to say how old the file is.
                        Arrival::Here | Arrival::Unknown => {
                            return self.hand_in(body, Class::Bounded);
                        }
                    }
                }
                Flow::Direct(direct) => {
                    body.direct = Some((direct, Expected::new()));
                    return self.watch_disk(body);
                }
                Flow::Timer(deadline, until) => {
                    self.set_waits(Waits::Timer);
                    if let Some(until) = until {
                        self.ring.count_for(self, until);
                    }
                    // One is still armed if something else called it.
                    self.stop_timer();
                    self.arm(deadline);
                }
                Flow::Enlist => {
                    self.set_waits(Waits::Call);
                    let watcher: Arc<dyn Watcher> = self.clone();
                    match body.action.enlist(watcher) {
                        None => {}
                        Some(outcome) => return self.conclude(body, outcome),
                    }
                }
                Flow::Worker(class) => return self.hand_in(body, class),
                Flow::Yield => {
                    *self.body.lock() = Some(body);
                    return self.clone().leave();
                }
            }
            if self.let_go(body) {
                return;
            }
            // A timer that fired while we armed it set CALLED but could
            // not queue work while we owned the request. Defer it just
            // as if it had fired after we let go: one that repeats often
            // would keep us here for good.
            if self.waits_for(Waits::Timer) {
                return self.clone().leave();
            }
            body = self.take_body();
            self.stop_timer();
        }
    }

    /// Puts the body back for the next one who takes the request. Returns
    /// whether that is over: whoever has the request keeps it if somebody
    /// called it meanwhile.
    fn let_go(&self, body: Body) -> bool {
        *self.body.lock() = Some(body);
        self.state
            .compare_exchange(OWNED, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Runs the action, as its thread or as a worker.
    fn make(&self, body: &mut Body, stage: Stage) -> Flow {
        let name = self.name();
        let context = Context {
            ring: &self.ring,
            name: &name,
            file: body.file.as_ref(),
            stage,
            is_prompt: false,
            is_echo: self.is_echo.load(Ordering::Relaxed),
            is_orphan: self.is_orphan.load(Ordering::Relaxed),
            has_posted: Cell::new(false),
        };
        let action = &mut body.action;
        // A timeout outlives its thread, and needs nobody's credentials.
        let cred = self
            .cred
            .as_deref()
            .filter(|_| !matches!(action, Action::Timeout(_)));
        let flow = acting_as(cred, || match stage {
            Stage::Worker => action.run(&context),
            _ => sched::attempt(|| action.run(&context)),
        });
        if context.has_posted.get() {
            self.ring.announce(false);
        }
        flow
    }

    /// Watches the file for `events`, and reports whether it only began to.
    /// `None` if the file never announces any.
    fn watch(self: &Arc<Self>, body: &mut Body, events: PollEvents) -> Option<bool> {
        if matches!(body.watched, Some((_, watched)) if watched == events) {
            return Some(false);
        }
        let head = body.file.as_ref()?.poll_head()?;
        self.unwatch(body);
        head.watch(self.watch_place(), self.clone(), events);
        body.watched = Some((head, events));
        Some(true)
    }

    fn watch_place(&self) -> Pin<&WatchPlace> {
        // SAFETY: a request is made in its `Arc` and never leaves it.
        unsafe { Pin::new_unchecked(&self.watch_place) }
    }

    fn unwatch(self: &Arc<Self>, body: &mut Body) {
        if let Some((head, _)) = body.watched.take() {
            head.unwatch(self.watch_place());
        }
    }

    fn arm(self: &Arc<Self>, deadline: time::Instant) {
        let timer = timer::arm(deadline, self.clone());
        *self.timer.lock() = Some(timer);
    }

    fn stop_timer(&self) {
        let timer = self.timer.lock().take();
        if let Some(timer) = timer {
            timer::cancel(timer);
        }
    }

    /// Waits for the disk, and keeps the request meanwhile: nothing takes a
    /// transfer back.
    fn watch_disk(self: &Arc<Self>, body: Body) {
        self.set_waits(Waits::Disk);
        let is_under_way = {
            let mut slot = self.body.lock();
            let (direct, _) = slot
                .insert(body)
                .direct
                .as_ref()
                .expect("the caller started it");
            direct.watch(self.clone())
        };
        if !is_under_way {
            let body = self.take_body();
            self.finish_disk(body);
        }
    }

    fn finish_disk(self: &Arc<Self>, mut body: Body) {
        let (direct, expected) = body.direct.take().expect("it waited for the disk");
        let outcome = self.finish_direct(&mut body, direct);
        self.conclude(body, outcome);
        drop(expected);
    }

    fn finish_direct(&self, body: &mut Body, direct: Direct) -> Outcome {
        let file = body.file.as_ref().expect("a transfer has a file");
        acting_as(self.cred.as_deref(), || body.action.finish(file, direct))
    }

    fn hand_in(self: &Arc<Self>, body: Body, class: Class) {
        *self.body.lock() = Some(body);
        self.set_waits(Waits::Worker);
        let mut identity = Identity::own();
        if let Some(cred) = self.cred.as_deref() {
            identity.cred = cred.clone();
        }
        let current = current();
        let workers = current.process().workers();
        workers.hand_in(class, identity, self.clone());
    }

    /// Says how the request ended: here, unless only its thread may.
    pub(super) fn conclude(self: &Arc<Self>, mut body: Body, outcome: Outcome) {
        let is_owner = Arc::ptr_eq(&sched::current(), &self.owner);
        if is_owner || !self.ring.has(IORING_SETUP_DEFER_TASKRUN) {
            return self.end(body, outcome, is_owner);
        }
        body.outcome = Some(outcome);
        *self.body.lock() = Some(body);
        self.clone().leave();
    }

    fn end(self: &Arc<Self>, mut body: Body, outcome: Outcome, is_owner: bool) {
        let ring = &self.ring;
        self.unwatch(&mut body);
        self.stop_timer();
        if let Action::Timeout(timeout) = &body.action {
            if let Some(until) = timeout.until() {
                ring.stop_counting(self, until);
            }
        }
        let Body {
            mut action,
            file,
            rest,
            guard,
            ..
        } = body;
        // What it waited for may have come as it was called off.
        let outcome = action.call_off().unwrap_or(outcome);
        let gone = ring.pending.lock().remove(self);
        let count = 1 + rest.len() as u32;
        let ended = ring.finish(&self.name(), outcome);
        drop((gone, action, file));
        if let Some(guard) = guard {
            guard.retire();
        }
        if let Some((entry, rest)) = ring.follow(ended, rest) {
            // Not made here, where a long chain would fill the stack.
            ring.defer_to(&self.owner, entry, rest);
        }
        ring.announce(!is_owner);
        ring.let_go(count);
    }

    /// Ends the request before its time, and returns what its cancellation
    /// ends in, whose result comes first. `EALREADY` if it is so far that it
    /// may end otherwise, and `ENOENT` if nothing can call it off.
    pub(super) fn cancel(self: &Arc<Self>) -> Result {
        if self.waits_for(Waits::Disk) {
            return Err(Errno::ENOENT);
        }
        if self.waits_for(Waits::Worker) {
            return self.cancel_job();
        }
        // One that repeats would go on for a ring that nobody has.
        let is_closed = self.ring.is_closed.load(Ordering::Acquire);
        if self.waits_for(Waits::Timer) && !is_closed {
            // One that has run out ends by itself.
            let body = self.seize().ok_or(Errno::EALREADY)?;
            self.state.fetch_or(CANCELLED, Ordering::AcqRel);
            self.end_soon(body);
            return Ok(0);
        }
        if self.state.fetch_or(CANCELLED | OWNED, Ordering::AcqRel) & OWNED == 0 {
            let body = self.take_body();
            self.end_soon(body);
        }
        // Linux counts these, and programs look for it.
        let is_counted = matches!(self.op, Op::FUTEX_WAIT | Op::FUTEX_WAITV | Op::WAITID);
        Ok(is_counted.into())
    }

    /// Cancels the request for its thread, which makes none any more: also one
    /// that has run out does not begin again.
    pub(super) fn abandon(self: &Arc<Self>) {
        if self.cancel() == Err(Errno::EALREADY) {
            self.state.fetch_or(CANCELLED, Ordering::AcqRel);
        }
    }

    /// Whether it is a timeout that nobody finds: one that was cancelled or has
    /// run out, whose result is yet to come. One that repeats is there again
    /// once its thread has begun it anew.
    pub(super) fn is_spent(&self) -> bool {
        let state = self.state.load(Ordering::Acquire);
        self.waits_for(Waits::Timer) && state & (CANCELLED | CALLED) != 0
    }

    /// Whether it is a timeout that was cancelled, and of which only the result
    /// is yet to come.
    fn is_called_off(&self) -> bool {
        self.waits_for(Waits::Timer) && self.state.load(Ordering::Acquire) & CANCELLED != 0
    }

    /// Leaves it to the request's thread to say that it was cancelled.
    fn end_soon(self: &Arc<Self>, mut body: Body) {
        body.outcome = Some(Outcome::error(Errno::ECANCELED));
        *self.body.lock() = Some(body);
        self.clone().leave();
    }

    /// Ends the timeout, as the request it limits is over.
    fn retire(self: &Arc<Self>) {
        if let Some(body) = self.seize() {
            let mut outcome = Outcome::error(Errno::ECANCELED);
            outcome.has_failed = false;
            self.conclude(body, outcome);
        }
    }

    fn cancel_job(self: &Arc<Self>) -> Result {
        self.state.fetch_or(CANCELLED, Ordering::AcqRel);
        let process = self.owner.user().ok_or(Errno::ENOENT)?.process();
        let job: Arc<dyn Job> = self.clone();
        let number = self.ticket.load(Ordering::Acquire);
        let ticket = (number != NO_TICKET).then(|| Ticket::of(number));
        match process.workers().withdraw(&job, ticket) {
            Withdrawal::Waiting => {
                let body = self.take_body();
                self.end_soon(body);
                Ok(0)
            }
            Withdrawal::Running => Err(Errno::EALREADY),
            Withdrawal::Unknown => Err(Errno::ENOENT),
        }
    }

    /// Has a request go on that [`Request::seize`] took and the caller
    /// changed. Its thread does so later, also if that is the caller, which is
    /// amid another request and acts with the credentials of that one.
    pub(super) fn resume(self: &Arc<Self>, mut body: Body) {
        self.unwatch(&mut body);
        *self.body.lock() = Some(body);
        self.clone().leave();
    }

    /// Puts back a timeout that [`Request::seize`] took, which waits as before.
    pub(super) fn put_back(self: &Arc<Self>, body: Body) {
        if !self.let_go(body) {
            self.clone().leave();
        }
    }

    /// Has a timeout that [`Request::seize`] took wait until `deadline`
    /// instead. It does so from here on, whenever its thread runs next, so that
    /// what follows in the same submission finds it waiting.
    pub(super) fn wait_until(self: &Arc<Self>, body: Body, deadline: time::Instant) {
        self.stop_timer();
        // The other deadline may have passed since.
        self.state.fetch_and(!CALLED, Ordering::AcqRel);
        self.arm(deadline);
        self.put_back(body);
    }
}

impl Watcher for Request {
    fn wake(self: Arc<Self>, events: PollEvents) {
        if events.intersects(BY_RING) {
            self.is_echo.store(true, Ordering::Relaxed);
        }
        match self.waits_for(Waits::Disk) {
            true => self.leave(),
            false => self.call(),
        }
    }
}

impl Expiry for Request {
    fn expire(self: Arc<Self>, _key: TimerKey) {
        self.call();
    }
}

impl Work for Request {
    fn run(self: Arc<Self>, by: By) {
        if by == By::Leaver && self.waits_for(Waits::Timer) && !self.is_called_off() {
            // It may begin again, and so keep a thread that ends for good.
            self.is_orphan.store(true, Ordering::Relaxed);
            return work::orphan(self);
        }
        let mut body = self.take_body();
        if let Some(outcome) = body.outcome.take() {
            return self.end(body, outcome, by != By::Kernel);
        }
        match (&body.direct, by) {
            (Some(_), _) => self.finish_disk(body),
            (None, By::Owner) => self.go_on(body, None),
            (None, _) if self.waits_for(Waits::Timer) => {
                self.is_orphan.store(true, Ordering::Relaxed);
                self.go_on(body, None)
            }
            // Without its thread nothing more can be done for it.
            (None, _) => self.end(body, Outcome::error(Errno::ECANCELED), by == By::Leaver),
        }
    }

    fn place(&self) -> Pin<&work::Place> {
        // SAFETY: as for `watch_place`.
        unsafe { Pin::new_unchecked(&self.work_place) }
    }

    /// Only who has the request changes what it waits for, and nobody has it
    /// while it is left.
    fn is_transfer(&self) -> bool {
        self.waits_for(Waits::Disk)
    }

    fn comes_before_rest(&self) -> bool {
        self.ends_by_itself()
    }
}

impl Job for Request {
    fn perform(self: Arc<Self>) {
        let mut body = self.take_body();
        let is_cancelled = || self.state.load(Ordering::Acquire) & CANCELLED != 0;
        if is_cancelled() {
            return self.conclude(body, Outcome::error(Errno::ECANCELED));
        }
        let outcome = match self.make(&mut body, Stage::Worker) {
            Flow::Done(outcome) if outcome.is(Errno::EINTR) && is_cancelled() => {
                Outcome::error(Errno::ECANCELED)
            }
            Flow::Done(outcome) => outcome,
            Flow::Direct(direct) => match Expected::by(&self.owner) {
                Some(expected) => {
                    body.direct = Some((direct, expected));
                    return self.watch_disk(body);
                }
                None => self.finish_direct(&mut body, direct),
            },
            _ => Outcome::error(Errno::EAGAIN),
        };
        self.conclude(body, outcome);
    }

    fn withdrawn(self: Arc<Self>) {
        let body = self.take_body();
        self.conclude(body, Outcome::error(Errno::ECANCELED));
    }

    fn waits_as(&self, ticket: Ticket) {
        self.ticket.store(ticket.number(), Ordering::Release);
    }
}

/// What the end of a request means for those linked to it.
pub(super) struct Ended {
    /// They are not made.
    pub breaks: bool,
    /// And nobody hears of it.
    pub is_silent: bool,
}

impl Ring {
    /// Posts how a request ended.
    pub(super) fn finish(&self, name: &Name, outcome: Outcome) -> Ended {
        let Outcome {
            res,
            mut flags,
            has_failed,
            notice,
        } = outcome;
        // Sending without a copy ends twice: once the bytes are sent, and
        // once the program may change them.
        let twice = matches!(name.op, Op::SEND_ZC | Op::SENDMSG_ZC);
        if twice {
            flags |= IORING_CQE_F_MORE;
        }
        let skips = name.has(IOSQE_CQE_SKIP_SUCCESS);
        let user_data = name.user_data;
        if has_failed || !skips {
            self.post(Completion {
                user_data,
                res,
                flags,
            });
        }
        if twice {
            self.post(Completion {
                user_data,
                res: notice,
                flags: IORING_CQE_F_NOTIF,
            });
        }
        Ended {
            breaks: has_failed && !name.has(IOSQE_IO_HARDLINK),
            is_silent: has_failed && skips,
        }
    }
}
