//! `io_uring`: rings of requests and of their results that a program shares
//! with the kernel.
//!
//! A request is made in the call that submits it, with the thread marked so
//! that it fails rather than waits ([`sched::attempt`]). One that is over
//! then has cost no thread and no memory. One that would wait becomes a
//! [`Request`](request::Request), which is made again once the file it waits
//! for is ready, once its pages or its disk blocks have come, or by a worker
//! of the process (`process::workers`) if only a call that sleeps can do it.
//!
//! What a request has left to do in the program's memory, with its files and
//! its credentials, is the work of the thread that submitted it
//! (`process::work`). A ring made with `IORING_SETUP_DEFER_TASKRUN` keeps
//! that work until the thread waits for its results, and a ring with
//! `IORING_SETUP_SQPOLL` has a kernel thread ([`poller`]) submit and do it.
//!
//! The program writes to the rings at any time. The kernel reads an index or
//! an entry once, checks what it read (the `uring` crate), and keeps to
//! itself whatever it has to rely on.
//!
//! Lock order: the locks of a ring are taken one at a time, except that
//! whoever holds one may post a completion, and that of the eventfd comes
//! before that of the work left. Nothing that a ring holds is dropped under
//! a lock, as the last reference to a file closes it.

mod buffers;
mod cancel;
mod completion;
mod memory;
mod ops;
mod poller;
pub mod record;
mod register;
mod request;
mod resources;
mod setup;
mod submit;
mod timeout;

use alloc::{
    collections::BTreeMap,
    format,
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    cell::Cell,
    fmt,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};

use abi::{uring::*, Errno, Personality};
use cred::{Capability, Cred};
use uring::{
    restrict::Restrictions,
    setup::{at, Layout},
};
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use self::{
    buffers::Group,
    completion::Completions,
    memory::Area,
    poller::Poller,
    register::Announcer,
    request::Pending,
    resources::{Buffer, Table},
    submit::{Drain, Submissions},
    timeout::Counted,
};
pub use self::{
    poller::{stop_all as stop_pollers, Pollers},
    register::io_uring_register,
    setup::{io_uring_setup, map, DISABLED, GROUP},
    submit::io_uring_enter,
};
use crate::{
    mm,
    poll::Head,
    process::{
        capable, current, with_cred,
        work::{self, Work},
    },
    sched::{self, Task},
    sync::IrqSpinLock,
};

type Result<T = u64, E = Errno> = core::result::Result<T, E>;

/// The part of the memory that all rings, their requests and results, and the
/// requests of AIO may take together.
const SHARE: u64 = 8;
/// The part of that which only those with privileges get, so that they can
/// still work when the others have taken all of theirs.
const RESERVE: u64 = 8;
/// The part of all of it that one user without privileges may have.
const USER_SHARE: u64 = 2;

/// The bytes they have.
static TAKEN: AtomicU64 = AtomicU64::new(0);

/// Those who have rings. An entry whose user is gone goes once another comes.
static USERS: IrqSpinLock<BTreeMap<(u32, bool), Weak<User>>> = IrqSpinLock::new(BTreeMap::new());

/// Who has the memory of rings, by the real user of whoever made them. What
/// they made with privileges counts for itself.
pub(crate) struct User {
    uid: u32,
    is_privileged: bool,
    taken: AtomicU64,
}

impl User {
    /// The user of the calling thread.
    pub fn of_caller() -> Arc<User> {
        let is_privileged = capable(Capability::SysResource) || capable(Capability::SysAdmin);
        User::of(with_cred(|cred| cred.uid), is_privileged)
    }

    /// The user `uid`, who is privileged or not.
    pub fn of(uid: u32, is_privileged: bool) -> Arc<User> {
        let name = (uid, is_privileged);
        let mut users = USERS.lock();
        if let Some(user) = users.get(&name).and_then(Weak::upgrade) {
            return user;
        }
        users.retain(|_, user| user.strong_count() > 0);
        let user = Arc::new(User {
            uid,
            is_privileged,
            taken: AtomicU64::new(0),
        });
        users.insert(name, Arc::downgrade(&user));
        user
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }

    pub fn is_privileged(&self) -> bool {
        self.is_privileged
    }

    /// Whether more is taken than there is for the user.
    fn is_short(&self) -> bool {
        let all = mm::stats().total_bytes / SHARE;
        let taken = TAKEN.load(Ordering::Relaxed);
        match self.is_privileged {
            true => taken > all,
            false => {
                taken > all - all / RESERVE || self.taken.load(Ordering::Relaxed) > all / USER_SHARE
            }
        }
    }

    fn take(&self, bytes: u64) -> Result<()> {
        self.insist(bytes);
        if self.is_short() {
            self.give(bytes);
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }

    /// Takes `bytes` even if there are none left, for what has to be kept.
    fn insist(&self, bytes: u64) {
        self.taken.fetch_add(bytes, Ordering::Relaxed);
        TAKEN.fetch_add(bytes, Ordering::Relaxed);
    }

    fn give(&self, bytes: u64) {
        self.taken.fetch_sub(bytes, Ordering::Relaxed);
        TAKEN.fetch_sub(bytes, Ordering::Relaxed);
    }
}

/// What a ring has set aside for the requests that wait on it.
struct Stock {
    bytes: uring::stock::Stock,
    user: Arc<User>,
}

impl Stock {
    fn new(user: &Arc<User>) -> Stock {
        Stock {
            bytes: Default::default(),
            user: user.clone(),
        }
    }

    /// Takes `bytes` out of it, which whoever has them gives back.
    fn take(&self, bytes: u64) -> Result<()> {
        let more = |bytes| self.user.take(bytes).is_ok();
        self.bytes.take(bytes, more).ok_or(Errno::ENOMEM)
    }

    fn give(&self, bytes: u64) {
        let over = self.bytes.give(bytes);
        if over > 0 {
            self.user.give(over);
        }
    }
}

impl Drop for Stock {
    fn drop(&mut self) {
        self.user.give(self.bytes.empty());
    }
}

/// Memory of the kernel's that a program had it set aside, counted in
/// [`TAKEN`] and for its user.
pub(crate) struct Room {
    bytes: u64,
    user: Arc<User>,
}

impl Room {
    fn none(user: &Arc<User>) -> Room {
        Room {
            bytes: 0,
            user: user.clone(),
        }
    }

    pub fn take(user: &Arc<User>, bytes: u64) -> Result<Room> {
        let mut room = Room::none(user);
        room.grow(bytes)?;
        Ok(room)
    }

    /// `bytes` even if there are none left, for what somebody has already.
    pub fn insisted(user: &Arc<User>, bytes: u64) -> Room {
        let mut room = Room::none(user);
        room.insist(bytes);
        room
    }

    fn grow(&mut self, bytes: u64) -> Result<()> {
        self.user.take(bytes)?;
        self.bytes += bytes;
        Ok(())
    }

    /// Takes `bytes` more even if there are none left, for what has to be
    /// kept.
    fn insist(&mut self, bytes: u64) {
        self.bytes += bytes;
        self.user.insist(bytes);
    }

    fn shrink(&mut self, bytes: u64) {
        self.bytes -= bytes;
        self.user.give(bytes);
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        self.shrink(self.bytes);
    }
}

/// What a ring made with `IORING_SETUP_DEFER_TASKRUN` keeps until its thread
/// waits for results.
#[derive(Default)]
struct Left {
    work: work::Works,
    /// Some of it may end in more than one result or in none, so its thread
    /// must not wait for more of it to come first.
    is_urgent: bool,
    /// The thread has its work left to itself after all, because it or the
    /// ring is going away.
    is_closed: bool,
    /// The thread ends, which it cannot before its transfers have: only the
    /// other work stays here.
    is_deserted: bool,
}

/// What a ring has to know about work that is left for a thread.
#[derive(Clone, Copy, Default)]
struct Nature {
    /// It ends in exactly one result.
    is_plain: bool,
    /// The file it works on.
    file: Option<usize>,
}

type Personalities = BTreeMap<u16, (Arc<Cred>, Room)>;

pub struct Ring {
    layout: Layout,
    /// Both rings' indexes, the completion entries and the index array.
    rings: Area,
    sqes: Area,
    submissions: IrqSpinLock<Submissions>,
    completions: Completions,
    /// Announces `IN` when there is something to take or to do.
    head: Arc<Head>,
    /// Somebody has asked for `head`.
    is_watched: AtomicBool,
    pending: IrqSpinLock<Pending>,
    /// Requests that are not over, but for those that wait in `drain`.
    unfinished: AtomicU32,
    drain: IrqSpinLock<Drain>,
    is_draining: AtomicBool,
    left: IrqSpinLock<Left>,
    files: IrqSpinLock<Table<Arc<OpenFile>>>,
    buffers: IrqSpinLock<Table<Buffer>>,
    groups: IrqSpinLock<BTreeMap<u16, Arc<Group>>>,
    announcer: IrqSpinLock<Option<Announcer>>,
    /// What [`Ring::announce`] has to look after besides whoever waits: a
    /// timeout that counts completions, or an eventfd.
    has_listeners: AtomicBool,
    /// What may be submitted and registered once the ring is enabled.
    limits: IrqSpinLock<Option<Restrictions>>,
    /// Timeouts that count results, and how many there are to be.
    counted: IrqSpinLock<Counted>,
    is_enabled: AtomicBool,
    is_restricted: AtomicBool,
    /// What its requests go by: a translator's are not those of the program.
    abi: Personality,
    /// A timeout can be the last to let go after a concurrent completion.
    personalities: work::DropInTask<IrqSpinLock<Personalities>>,
    /// The thread that `IORING_SETUP_SINGLE_ISSUER` says is the only one to
    /// submit.
    issuer: IrqSpinLock<Weak<Task>>,
    poller: Option<Arc<Poller>>,
    /// Whom its requests are made as if not as the thread that submits them:
    /// that may be the poller of another ring.
    cred: Option<work::DropInTask<Arc<Cred>>>,
    is_closed: AtomicBool,
    /// Whose it is, who has all the memory that comes with it.
    user: Arc<User>,
    /// For the requests that wait.
    stock: Stock,
    _room: Room,
}

impl Ring {
    /// Sets `bytes` aside for the user of the ring.
    fn room(&self, bytes: u64) -> Result<Room> {
        Room::take(&self.user, bytes)
    }

    fn has(&self, flag: u32) -> bool {
        self.layout.flags & flag != 0
    }

    /// The flags that the program reads at `SQ_FLAGS`.
    fn raise(&self, flag: u32) {
        self.rings
            .word(at::SQ_FLAGS)
            .fetch_or(flag, Ordering::SeqCst);
    }

    fn lower(&self, flag: u32) {
        self.rings
            .word(at::SQ_FLAGS)
            .fetch_and(!flag, Ordering::SeqCst);
    }

    /// Leaves `work` for `owner`, as the ring is made to.
    fn leave(&self, owner: &Arc<Task>, work: Arc<dyn Work>, nature: Nature) {
        let Nature { is_plain, file } = nature;
        if self.has(IORING_SETUP_DEFER_TASKRUN) {
            let mut left = self.left.lock();
            if !left.is_closed && !(left.is_deserted && work.is_transfer()) {
                left.work.push(work);
                left.is_urgent |= !is_plain;
                let (count, urgent) = (left.work.len() as u32, left.is_urgent);
                drop(left);
                if self.has(IORING_SETUP_TASKRUN_FLAG) {
                    self.raise(IORING_SQ_TASKRUN);
                }
                return self.call_for_work(count, urgent, file);
            }
        }
        match self.has(IORING_SETUP_COOP_TASKRUN) {
            true => {
                if self.has(IORING_SETUP_TASKRUN_FLAG) {
                    self.raise(IORING_SQ_TASKRUN);
                }
                work::leave_quietly(owner, work);
            }
            false => work::leave(owner, work),
        }
    }

    /// Does what was left for the calling thread.
    fn do_work(&self) {
        if self.has(IORING_SETUP_TASKRUN_FLAG) {
            self.lower(IORING_SQ_TASKRUN);
        }
        work::run();
        if !self.has(IORING_SETUP_DEFER_TASKRUN) || !self.is_issuer() {
            return;
        }
        let work = {
            let mut left = self.left.lock();
            left.is_urgent = false;
            core::mem::take(&mut left.work)
        };
        work::run_each(work, work::By::Owner);
    }

    /// Whether the calling thread is the one that submits.
    fn is_issuer(&self) -> bool {
        let issuer = self.issuer.lock();
        core::ptr::eq(issuer.as_ptr(), Arc::as_ptr(current().task()))
    }

    /// Keeps no more work to itself: what it has and what comes goes to the
    /// thread it is for.
    fn stop_deferring(&self) {
        let work = {
            let mut left = self.left.lock();
            left.is_closed = true;
            core::mem::take(&mut left.work)
        };
        let issuer = self.issuer.lock().upgrade();
        for work in work {
            match &issuer {
                Some(issuer) => work::leave(issuer, work),
                None => work::orphan(work),
            }
        }
    }

    /// The calling thread, which is the one that submits, ends: gives it the
    /// transfers that are over and those to come, as it waits for them.
    fn desert(&self) {
        let transfers = {
            let mut left = self.left.lock();
            left.is_deserted = true;
            left.work.take_transfers()
        };
        for transfer in transfers {
            work::leave(current().task(), transfer);
        }
    }

    /// The last descriptor of the ring is gone: ends what would hold it.
    fn close(self: &Arc<Self>) {
        self.is_closed.store(true, Ordering::Release);
        if let Some(poller) = &self.poller {
            poller.forget(self);
        }
        self.stop_deferring();
        self.fail_deferred(|_| true);
        self.cancel_everything(|_| true);
        let files = self.files.lock().clear();
        let buffers = self.buffers.lock().clear();
        let groups = core::mem::take(&mut *self.groups.lock());
        let announcer = self.announcer.lock().take();
        drop((files, buffers, groups, announcer));
    }

    /// Whether there is something to take, or to do for whoever asks.
    fn is_ready(&self) -> bool {
        self.unread() > 0 || self.completions.has_overflown() || !self.left.lock().work.is_empty()
    }
}

/// The open file of a ring, which closes the ring when it goes.
pub struct RingFile(Arc<Ring>);

impl RingFile {
    pub(self) fn of(file: &OpenFile) -> Option<Arc<Ring>> {
        file.ops_as::<RingFile>().map(|file| file.0.clone())
    }
}

/// Whether `file` is a ring, which no other ring and no socket may hold.
pub fn is_ring(file: &OpenFile) -> bool {
    file.is_ops::<RingFile>()
}

impl FileOps for RingFile {
    fn read(&self, _file: &OpenFile, _buf: &mut [u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let ring = &self.0;
        let mut events = PollEvents(0);
        if ring.is_ready() {
            events = events | PollEvents::IN | PollEvents::RDNORM;
        }
        if ring.room_to_submit() > 0 {
            events = events | PollEvents::OUT | PollEvents::WRNORM;
        }
        events
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        self.0.is_watched.store(true, Ordering::SeqCst);
        Some(self.0.head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        self.0.close();
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[io_uring]".to_vec()
    }

    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        out.write_str(&self.0.describe())
    }
}

impl Ring {
    /// What `/proc/<pid>/fdinfo` says about it.
    fn describe(&self) -> String {
        let taken = self.submissions.lock().head();
        let task = self.poller.as_ref().and_then(|poller| poller.task());
        let polls = |task: &Arc<Task>| Some((i64::from(task.user()?.tid()), task.cpu() as i64));
        let (tid, cpu) = task.as_ref().and_then(polls).unwrap_or((-1, -1));
        format!(
            "SqMask:\t{:#x}\nSqHead:\t{}\nSqTail:\t{}\nCachedSqHead:\t{}\n\
             CqMask:\t{:#x}\nCqHead:\t{}\nCqTail:\t{}\nCachedCqTail:\t{}\n\
             SqThread:\t{tid}\nSqThreadCpu:\t{cpu}\nUserFiles:\t{}\nUserBufs:\t{}\n",
            self.layout.sq_entries - 1,
            self.rings.word(at::SQ_HEAD).load(Ordering::Relaxed),
            self.rings.word(at::SQ_TAIL).load(Ordering::Relaxed),
            taken,
            self.layout.cq_entries - 1,
            self.rings.word(at::CQ_HEAD).load(Ordering::Relaxed),
            self.rings.word(at::CQ_TAIL).load(Ordering::Relaxed),
            self.completions.posted(),
            self.files.lock().len(),
            self.buffers.lock().len(),
        )
    }
}

/// What a thread has to do with rings.
pub struct Attached {
    /// The rings it submitted to.
    rings: IrqSpinLock<Vec<Weak<Ring>>>,
    /// The rings it registered to name them without a descriptor.
    registered: IrqSpinLock<Vec<Option<Arc<OpenFile>>>>,
}

impl Attached {
    pub(crate) const fn new() -> Attached {
        Attached {
            rings: IrqSpinLock::new(Vec::new()),
            registered: IrqSpinLock::new(Vec::new()),
        }
    }

    pub fn is_empty(&self) -> bool {
        let lives = |ring: &Weak<Ring>| ring.strong_count() > 0;
        !self.rings.lock().iter().any(lives) && self.registered.lock().iter().all(Option::is_none)
    }

    fn remember(&self, ring: &Arc<Ring>) {
        let mut rings = self.rings.lock();
        let known = |one: &Weak<Ring>| core::ptr::eq(one.as_ptr(), Arc::as_ptr(ring));
        if !rings.iter().any(known) {
            rings.retain(|one| one.strong_count() > 0);
            rings.push(Arc::downgrade(ring));
        }
    }

    fn nth(&self, at: usize) -> Option<Weak<Ring>> {
        self.rings.lock().get(at).cloned()
    }

    /// Takes the rings that are still there from the thread, which is done
    /// with all of them.
    fn detach(&self) -> Vec<Arc<Ring>> {
        let registered = core::mem::take(&mut *self.registered.lock());
        drop(registered);
        let rings = core::mem::take(&mut *self.rings.lock());
        rings.iter().filter_map(Weak::upgrade).collect()
    }
}

/// Waits until what it gets returns a value.
pub type Wait<'a> = &'a dyn Fn(&dyn Fn() -> Option<()>);

/// Has the transfers of the calling thread end, with whatever else [ends by
/// itself](request::Request::ends_by_itself) and the requests linked to it, or
/// gives up once it `is_over`. The results are in the rings then: also in one
/// made with `IORING_SETUP_DEFER_TASKRUN`, whose thread did not ask for them.
/// `wait` hears of the latter.
pub fn finish_transfers(is_over: &dyn Fn() -> bool, wait: Wait<'_>) {
    let current = current();
    let mut at = 0;
    while let Some(ring) = current.thread().rings.nth(at) {
        at += 1;
        let ring = ring.upgrade();
        if ring.is_some_and(|ring| ring.finish_transfers_of(current.task(), is_over, wait)) {
            // The work that is left for a thread is that of all its rings.
            at = 0;
        }
    }
}

impl Ring {
    /// Does what was left for the calling thread and has to be done before that
    /// rests. The rest stays, as a program that asks for nothing yet may still
    /// take a timeout back. It is among `others` until [`Ring::put_back`].
    /// Returns whether there was anything to do.
    fn do_before_rest(&self, others: &mut Left) -> bool {
        let had_any = work::run();
        if !self.has(IORING_SETUP_DEFER_TASKRUN) || !self.is_issuer() {
            return had_any;
        }
        let work = {
            let mut left = self.left.lock();
            others.is_urgent |= core::mem::take(&mut left.is_urgent);
            core::mem::take(&mut left.work)
        };
        let mut first = work::Works::new();
        for one in work {
            match one.comes_before_rest() {
                true => first.push(one),
                false => others.work.push(one),
            }
        }
        let has_any = !first.is_empty();
        work::run_each(first, work::By::Owner);
        had_any || has_any
    }

    /// Leaves `others` for `owner` again, before what came since.
    fn put_back(&self, others: Left, owner: &Arc<Task>) {
        let Left {
            mut work,
            is_urgent,
            ..
        } = others;
        if !self.has(IORING_SETUP_DEFER_TASKRUN) || !self.is_issuer() {
            return;
        }
        if self.has(IORING_SETUP_TASKRUN_FLAG) {
            self.lower(IORING_SQ_TASKRUN);
        }
        let mut left = self.left.lock();
        if left.is_closed {
            drop(left);
            return work.for_each(|work| work::leave(owner, work));
        }
        for one in core::mem::take(&mut left.work) {
            work.push(one);
        }
        let has_any = !work.is_empty();
        left.work = work;
        left.is_urgent = has_any && (left.is_urgent || is_urgent);
        drop(left);
        if has_any {
            if self.has(IORING_SETUP_TASKRUN_FLAG) {
                self.raise(IORING_SQ_TASKRUN);
            }
            // Whoever looked meanwhile found nothing.
            if self.is_watched.load(Ordering::SeqCst) {
                self.head.echo(PollEvents::IN | PollEvents::RDNORM);
            }
        }
    }

    /// As [`finish_transfers`], for this ring and `owner`, the calling thread.
    /// Returns whether there was anything to do.
    fn finish_transfers_of(
        &self,
        owner: &Arc<Task>,
        is_over: &dyn Fn() -> bool,
        wait: Wait<'_>,
    ) -> bool {
        let is_meant = |request: &request::Request| {
            Arc::ptr_eq(request.owner(), owner) && request.ends_by_itself()
        };
        // Those before it are over, so that all looks together take no longer
        // than the list is.
        let first = Cell::new(0);
        let is_under_way = || {
            let pending = self.pending.lock();
            let next = pending.first_from(first.get(), is_meant);
            // One that was linked to another may have got a place before that.
            let next = next.or_else(|| pending.first_from(0, is_meant));
            first.set(next.unwrap_or(0));
            next.is_some()
        };
        let has_work = || work::is_left() || self.is_issuer() && !self.left.lock().work.is_empty();
        let mut had_any = false;
        let mut others = Left::default();
        while !is_over() && (has_work() || is_under_way()) {
            had_any |= self.do_before_rest(&mut others) | is_under_way();
            let ready = || (is_over() || has_work() || !is_under_way()).then_some(());
            self.while_told_of_all(|| wait(&ready));
        }
        self.put_back(others, owner);
        had_any
    }
}

/// The calling thread ends: its requests that could hold a ring open for good
/// end. Nobody is left to ask a ring that only it submitted to for the results
/// of the others.
pub fn leave() {
    let current = current();
    for ring in current.thread().rings.detach() {
        let ends_some = ring.cancel_everything(|request| {
            Arc::ptr_eq(request.owner(), current.task()) && request.is_on_ring()
        });
        if ring.is_issuer() {
            match ends_some {
                true => ring.stop_deferring(),
                false => ring.desert(),
            }
        }
    }
}

/// The calling thread runs another program: ends everything it asked for, on
/// any ring, and waits until nothing is left of it. A request is made with
/// the credentials that its thread has at the time, so one that outlived this
/// would be the old program's with the privileges of the new one.
///
/// What is linked to a request, or waits for others to be over, is not made
/// any more, and no timeout begins again. So this takes as long as the
/// transfers that the disk has begun and the calls that workers are amid, and
/// no signal cuts that short.
pub fn end_all() {
    let current = current();
    let (task, process) = (current.task(), current.process());
    poller::stop_all(process);
    let rings = current.thread().rings.detach();
    // What is over by now says so before the rest is called off.
    rings.iter().for_each(|ring| ring.do_work());
    for ring in &rings {
        if ring.is_issuer() {
            ring.stop_deferring();
        }
    }
    loop {
        for ring in &rings {
            ring.fail_deferred(|owner| Arc::ptr_eq(owner, task));
            ring.abandon_everything(task);
        }
        work::settle();
        // Only jobs of rings are left: those of AIO were waited for.
        process.abandon_jobs(task);
        work::settle();
        let has_some = rings.iter().any(|ring| ring.has_some_of(task));
        // In this order: what another process had in hand is left before the
        // ring has it no more.
        if !has_some && !work::is_left() {
            return;
        }
        // Another process that shares the ring is amid handing it over.
        sched::yield_now();
    }
}
