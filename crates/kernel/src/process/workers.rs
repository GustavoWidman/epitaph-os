//! The worker threads of a process: kernel threads that do for its threads,
//! with their address space, files, root and credentials, what has to sleep
//! and must not keep them.
//!
//! A worker is made when a job comes and none is idle, up to a limit for
//! each [`Class`], and ends after a while without a job. Workers are in no
//! list of the process's threads, so signals and `/proc` pass them by, but
//! what they use counts as the process's.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    ops::Range,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    time::Duration,
};

use cred::Cred;
use spin::Once;
use vfs::{FdTable, FsContext};
use ::{paged::Row, uring::jobs::Waiting};

use super::{current, work, Mm, Process, Resources, Thread, ThreadSignals, NO_ALTSTACK};
use crate::{
    arch::{CurrentArch, User},
    mm::user,
    namespace::Namespaces,
    percpu::{self, CpuSet, MAX_CPUS},
    sched::{self, Task, WaitQueue},
    sync::IrqSpinLock,
    time,
};

/// How long a worker waits for another job.
const PATIENCE: Duration = Duration::from_secs(5);
/// The most workers for jobs that may wait for something that never comes.
const UNBOUNDED_LIMIT: u32 = 256;

/// What kind of job it is, which decides how many are done at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Ends as soon as the disk has done its part.
    Bounded,
    /// May wait for anything.
    Unbounded,
    /// Ends as soon as the disk has done its part, and its thread waits for
    /// that before it ends. Jobs of the other classes can hold up those
    /// behind them for good, so it shares no worker with them.
    Awaited,
}

const CLASSES: usize = 3;

/// Whom a job is done as.
#[derive(Clone)]
pub struct Identity {
    /// The thread that the job is for.
    pub owner: Arc<Task>,
    pub mm: Arc<Mm>,
    pub files: Arc<FdTable>,
    pub fs: Arc<FsContext>,
    pub namespaces: Arc<Namespaces>,
    pub cred: Arc<Cred>,
}

impl Identity {
    /// The calling thread's.
    pub fn own() -> Identity {
        let current = current();
        let thread = current.thread();
        Identity {
            owner: current.task().clone(),
            mm: thread.mm(),
            files: thread.files(),
            fs: thread.fs(),
            namespaces: thread.namespaces(),
            cred: thread.cred(),
        }
    }
}

pub trait Job: Send + Sync {
    /// Does it, on a worker with the identity it was handed in with.
    fn perform(self: Arc<Self>);

    /// It was taken back before a worker got to it.
    fn withdrawn(self: Arc<Self>);

    /// It waits for a worker as `ticket`, which one that may be taken back
    /// by itself keeps. Called under a lock.
    fn waits_as(&self, _ticket: Ticket) {}
}

/// Which of the jobs that were handed in one is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket(u64);

impl Ticket {
    fn new(at: usize, number: u64) -> Ticket {
        Ticket(number * CLASSES as u64 + at as u64)
    }

    /// As one that [`Ticket::number`] returned.
    pub fn of(number: u64) -> Ticket {
        Ticket(number)
    }

    pub fn number(self) -> u64 {
        self.0
    }

    pub fn is_of(self, class: Class) -> bool {
        self.place().0 == class as usize
    }

    /// The index of its class, and its place among the jobs of that.
    fn place(self) -> (usize, u64) {
        let classes = CLASSES as u64;
        ((self.0 % classes) as usize, self.0 / classes)
    }
}

struct Item {
    job: Arc<dyn Job>,
    identity: Identity,
}

/// The bytes that a job takes while it waits, in the nodes of a tree that may
/// be half empty.
pub const WAITING_BYTES: u64 = 2 * (size_of::<Item>() + size_of::<u64>()) as u64;
/// How many jobs are looked at with the lock held.
const AT_ONCE: usize = 64;

/// A job that a worker is doing.
struct Running {
    job: Arc<dyn Job>,
    owner: Arc<Task>,
    worker: Arc<Task>,
}

#[derive(Default)]
struct State {
    waiting: [Waiting<Item>; CLASSES],
    running: Row<Running>,
    workers: [u32; CLASSES],
    idle: [u32; CLASSES],
    /// The process ends: no job is taken.
    closed: bool,
}

impl State {
    /// Takes the next job that waits in class `at`, for the idle `worker`.
    fn begin(&mut self, at: usize, worker: &Arc<Task>) -> Option<Item> {
        let item = self.waiting[at].pop()?;
        self.idle[at] -= 1;
        self.running.push_back(Running {
            job: item.job.clone(),
            owner: item.identity.owner.clone(),
            worker: worker.clone(),
        });
        Some(item)
    }
}

pub struct Workers {
    state: IrqSpinLock<State>,
    limits: [AtomicU32; CLASSES],
    /// The CPUs its workers may run on.
    cpus: AtomicU64,
    /// Idle workers of each class.
    come: [WaitQueue; CLASSES],
    /// Whoever waits for jobs or workers to be done.
    gone: WaitQueue,
}

/// What became of a job that was taken back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Withdrawal {
    /// Nobody had begun it, and nobody will.
    Waiting,
    /// A worker is at it, which was told to stop waiting.
    Running,
    /// It is done, or was never handed in.
    Unknown,
}

/// The most workers of each class at once, unless the program says otherwise.
fn limits_at_first() -> [u32; CLASSES] {
    let cpus = percpu::online().iter().count() as u32;
    [4 * cpus, UNBOUNDED_LIMIT, 4 * cpus]
}

impl Workers {
    pub(super) fn new() -> Workers {
        Workers {
            state: IrqSpinLock::new(State::default()),
            limits: limits_at_first().map(AtomicU32::new),
            cpus: AtomicU64::new(CpuSet::ALL.0),
            come: [const { WaitQueue::new() }; CLASSES],
            gone: WaitQueue::new(),
        }
    }

    /// Hands in `job` for the calling thread's process, to be done as
    /// `identity`.
    pub fn hand_in(&self, class: Class, identity: Identity, job: Arc<dyn Job>) {
        let at = class as usize;
        let short = {
            let mut state = self.state.lock();
            if state.closed {
                drop(state);
                return job.withdrawn();
            }
            job.waits_as(Ticket::new(at, state.waiting[at].next_number()));
            state.waiting[at].push(Item { job, identity });
            let idle = state.idle[at] as usize;
            let limit = self.limits[at].load(Ordering::Relaxed);
            let short = state.waiting[at].len() > idle && state.workers[at] < limit;
            state.workers[at] += u32::from(short);
            short
        };
        if !short {
            self.come[at].wake_one();
            return;
        }
        if !self.add_worker(class) {
            // Another worker gets to it, or else nobody does.
            let mut state = self.state.lock();
            state.workers[at] -= 1;
            let is_stranded = state.workers[at] == 0;
            let stranded = 0..state.waiting[at].next_number();
            drop(state);
            if is_stranded {
                self.take_back(at, stranded, |_| true);
            }
        }
    }

    /// Takes back `job`, which waits as `ticket` if it does, or tells the
    /// worker that is at it to stop waiting. One that had not begun is the
    /// caller's to end.
    pub fn withdraw(&self, job: &Arc<dyn Job>, ticket: Option<Ticket>) -> Withdrawal {
        let same = |other: &Arc<dyn Job>| core::ptr::addr_eq(Arc::as_ptr(other), Arc::as_ptr(job));
        let mut state = self.state.lock();
        let waiting = ticket.map(Ticket::place);
        if let Some(item) = waiting.and_then(|(at, number)| state.waiting[at].remove(number)) {
            drop(state);
            drop(item);
            return Withdrawal::Waiting;
        }
        match state.running.iter().find(|running| same(&running.job)) {
            Some(running) => {
                interrupt(&running.worker);
                Withdrawal::Running
            }
            None => Withdrawal::Unknown,
        }
    }

    /// Ends every job for `owner`, and waits for those under way.
    fn abandon(&self, owner: &Arc<Task>) {
        let is = |task: &Arc<Task>| Arc::ptr_eq(task, owner);
        self.give_up(
            |item| is(&item.identity.owner),
            |running| is(&running.owner),
        );
        self.gone.wait_until(|| {
            (!self.state.lock().running.iter().any(|one| is(&one.owner))).then_some(())
        });
    }

    /// Ends every job and every worker, and waits until they are gone.
    pub fn close(&self) {
        self.state.lock().closed = true;
        self.give_up(|_| true, |_| true);
        for come in &self.come {
            come.wake_all();
        }
        self.gone
            .wait_until(|| (self.state.lock().workers == [0; CLASSES]).then_some(()));
    }

    fn give_up(&self, waiting: impl Fn(&Item) -> bool, running: impl Fn(&Running) -> bool) {
        for at in 0..CLASSES {
            self.take_back(at, 0..u64::MAX, &waiting);
        }
        let state = self.state.lock();
        let meant = state.running.iter().filter(|one| running(one));
        meant.for_each(|one| interrupt(&one.worker));
    }

    /// Ends the jobs of class `at` that wait with these `numbers` and are
    /// meant, some at a time.
    fn take_back(&self, at: usize, mut numbers: Range<u64>, is_meant: impl Fn(&Item) -> bool) {
        while !numbers.is_empty() {
            let mut over = Vec::new();
            numbers = {
                let mut state = self.state.lock();
                state.waiting[at].take_among(numbers, AT_ONCE, &is_meant, &mut over)
            };
            over.into_iter().for_each(|item| item.job.withdrawn());
        }
    }

    /// The most workers for bounded and for unbounded jobs at once, which
    /// `limits` replaces where it is not 0.
    pub fn set_limits(&self, limits: [u32; 2]) -> [u32; 2] {
        let mut old = [0; 2];
        for (at, limit) in limits.into_iter().enumerate() {
            let most = [4 * MAX_CPUS as u32, UNBOUNDED_LIMIT][at];
            old[at] = match limit {
                0 => self.limits[at].load(Ordering::Relaxed),
                limit => self.limits[at].swap(limit.min(most), Ordering::Relaxed),
            };
        }
        old
    }

    /// Whether one of them is at a job.
    pub fn are_at_work(&self) -> bool {
        !self.state.lock().running.is_empty()
    }

    /// Whether the program said how many there may be, or on which CPUs.
    pub fn are_chosen(&self) -> bool {
        let limits = self.limits.each_ref();
        limits.map(|limit| limit.load(Ordering::Relaxed)) != limits_at_first()
            || self.cpus.load(Ordering::Relaxed) != CpuSet::ALL.0
    }

    /// Has the workers, and those to come, run on `cpus`.
    pub fn set_cpus(&self, cpus: CpuSet) {
        self.cpus.store(cpus.0, Ordering::Relaxed);
        let running: Row<Arc<Task>> = {
            let state = self.state.lock();
            state.running.iter().map(|one| one.worker.clone()).collect()
        };
        for worker in &running {
            sched::set_affinity(worker, cpus);
        }
    }

    fn add_worker(&self, class: Class) -> bool {
        let process = current().process().clone();
        let name = alloc::format!("iou-wrk-{}", process.pid());
        let cpus = CpuSet(self.cpus.load(Ordering::Relaxed));
        let serve = {
            let process = process.clone();
            move || process.workers().serve(class)
        };
        start_thread(&process, &name, cpus, serve).is_some()
    }

    /// What a worker does with its life.
    fn serve(&self, class: Class) {
        let me = current();
        sched::serve(
            || self.next(class, me.task()),
            |item| {
                // Nothing is held here, and what stops the job ends the wait.
                sched::stop_if_starved(|| false);
                me.thread().adopt(&item.identity);
                item.job.clone().perform();
                me.thread().shed();
                self.done(item, me.task());
            },
        );
    }

    /// The next job, which `worker` is at from here on; `None` once none
    /// came for a while.
    fn next(&self, class: Class, worker: &Arc<Task>) -> Option<Item> {
        let at = class as usize;
        self.state.lock().idle[at] += 1;
        let deadline = time::now() + PATIENCE;
        let found = self.come[at].wait_until_deadline(Some(deadline), || {
            let mut state = self.state.lock();
            let found = state.begin(at, worker);
            (found.is_some() || state.closed).then_some(found)
        });
        if let Some(Some(item)) = found {
            return Some(item);
        }
        {
            let mut state = self.state.lock();
            // One that came as the wait ended counts on this worker.
            if let Some(item) = state.begin(at, worker) {
                return Some(item);
            }
            state.idle[at] -= 1;
            // First, as the process may end once no worker is counted.
            current().process().remove_helper(worker);
            state.workers[at] -= 1;
        }
        self.gone.wake_all();
        None
    }

    fn done(&self, item: Item, worker: &Arc<Task>) {
        {
            let mut state = self.state.lock();
            state
                .running
                .retain(|one| !Arc::ptr_eq(&one.worker, worker));
            // Under the lock, so that what stops this job stops no other.
            let thread = worker.user().expect("a worker has a user side");
            thread.exit_requested.store(false, Ordering::Release);
        }
        drop(item);
        self.gone.wake_all();
    }
}

/// Has `worker` stop waiting: what it waits in fails with `EINTR`.
fn interrupt(worker: &Arc<Task>) {
    let thread = worker.user().expect("a worker has a user side");
    thread.exit_requested.store(true, Ordering::Release);
    sched::interrupt(worker);
}

/// Starts a kernel thread of the calling thread's process, `process`, which
/// ends after `body`.
fn start_thread(
    process: &Arc<Process>,
    name: &str,
    cpus: CpuSet,
    body: impl FnOnce() + Send + 'static,
) -> Option<Arc<Task>> {
    let body = move || {
        body();
        end();
        sched::exit as sched::Next
    };
    let stack = sched::user_stack().ok()?;
    let thread = new_thread(process, name);
    let task = sched::new_user_task("worker", stack, thread, cpus, body);
    process.add_helper(&task);
    sched::wake(&task);
    Some(task)
}

/// The user side of a kernel thread of `process`. It is never inlined, so that
/// what it is built from is not in the frame of the caller.
#[inline(never)]
fn new_thread(process: &Arc<Process>, name: &str) -> Box<Thread> {
    let mut thread = Box::new(Thread::new(
        process.pid(),
        process.clone(),
        current().thread().cred(),
        None,
        Resources::default(),
        ThreadSignals::new(u64::MAX, NO_ALTSTACK),
        CurrentArch::new_user_context(),
    ));
    thread.is_helper = true;
    thread.set_comm(name.as_bytes());
    thread
}

/// A kernel thread of a process that does one thing as one identity for as
/// long as it is there.
pub struct Helper {
    task: Once<Arc<Task>>,
    is_gone: AtomicBool,
    gone: WaitQueue,
}

impl Helper {
    /// Starts one for the calling thread's process, which runs `body` on
    /// `cpus` as `identity`. Whoever ends the process has to join it first.
    pub fn start(
        name: &str,
        cpus: CpuSet,
        identity: Identity,
        body: impl FnOnce() + Send + 'static,
    ) -> Option<Arc<Helper>> {
        let helper = Arc::new(Helper {
            task: Once::new(),
            is_gone: AtomicBool::new(false),
            gone: WaitQueue::new(),
        });
        let serve = {
            let helper = helper.clone();
            move || {
                let me = current();
                me.thread().adopt(&identity);
                drop(identity);
                body();
                work::finish();
                me.thread().shed();
                me.process().remove_helper(me.task());
                helper.is_gone.store(true, Ordering::Release);
                helper.gone.wake_all();
            }
        };
        let task = start_thread(current().process(), name, cpus, serve)?;
        helper.task.call_once(|| task);
        Some(helper)
    }

    pub fn task(&self) -> &Arc<Task> {
        self.task.get().expect("set as it starts")
    }

    /// Waits until it has let go of what its identity is.
    pub fn join(&self) {
        self.gone
            .wait_until(|| self.is_gone.load(Ordering::Acquire).then_some(()));
    }
}

/// Ends the calling worker.
fn end() {
    let current = current();
    let process = current.process();
    let _threads = process.threads.lock();
    process.keep_usage(current.task());
}

impl Thread {
    /// Makes the calling worker act as `identity` says.
    fn adopt(&self, identity: &Identity) {
        let resources = Resources::new(
            Some(identity.mm.clone()),
            identity.files.clone(),
            identity.fs.clone(),
            identity.namespaces.clone(),
        );
        drop(self.change_resources(|own| core::mem::replace(own, resources)));
        self.act_as(identity.cred.clone());
        identity.mm.activate();
    }

    /// Lets go of what [`Thread::adopt`] took.
    fn shed(&self) {
        user::deactivate();
        drop(self.change_resources(core::mem::take));
    }
}

impl Process {
    /// The workers of the process, none until there is a job.
    pub fn workers(&self) -> &Workers {
        self.workers.call_once(Workers::new)
    }

    /// Ends every job for `owner`, the calling thread, and waits for those
    /// that a worker is amid.
    pub fn abandon_jobs(&self, owner: &Arc<Task>) {
        if let Some(workers) = self.workers.get() {
            workers.abandon(owner);
        }
    }
}
