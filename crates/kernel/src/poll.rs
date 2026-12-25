//! Readiness. Every file whose readiness changes owns a `Head`: the
//! watchers of that file, each with the events it asked about. A change
//! calls `notify` with the events it may have made ready, which reaches
//! only the watchers of that file that asked about one of them.
//!
//! A watcher is a task that blocks in `poll`, `select` or a call on the
//! file itself, or an `epoll` interest. A task watches with itself, so a
//! wait allocates nothing once its head has room for it. More room is made
//! before the head is locked.

use alloc::{collections::VecDeque, sync::Arc};
use core::{
    sync::atomic::{fence, AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use abi::Errno;
use vfs::{PollEvents, PollHead, Watcher, WatcherRoom, Watchers};

use crate::{
    cgroup::memory,
    percpu,
    process::signal::{self, Restart},
    sched::{self, Task},
    smp,
    sync::IrqSpinLock,
    time::{
        self,
        wall::{self, End},
        Instant,
    },
};

/// What every watcher hears whether or not it asked.
pub const ALWAYS: PollEvents = PollEvents(PollEvents::ERR.0 | PollEvents::HUP.0);

/// Says that a ring made the announcement, perhaps through an eventfd or an
/// `epoll`. A request of a ring that hears of it and goes on waiting would
/// call its own ring again and again.
pub const BY_RING: PollEvents = PollEvents(1 << 27);

/// The watchers of one file.
pub struct Head {
    watchers: IrqSpinLock<Watchers>,
    /// How many there are. Changed with the lock held.
    count: AtomicU32,
}

impl Head {
    pub const fn new() -> Head {
        Head {
            watchers: IrqSpinLock::new(Watchers::new()),
            count: AtomicU32::new(0),
        }
    }

    /// Whether anybody watches. Who finds nobody after a change need not
    /// announce it: whoever comes to watch looks for changes after that.
    #[inline]
    pub fn is_watched(&self) -> bool {
        // Orders the change before the look, as the one in `watch` does for
        // the other side.
        fence(Ordering::SeqCst);
        self.count.load(Ordering::Relaxed) != 0
    }

    /// `events` may have become ready: wakes the watchers that asked about
    /// any of them. Call it after the change, outside the file's own lock.
    pub fn notify(&self, events: PollEvents) {
        self.call(|watchers| watchers.wake(events));
    }

    /// [`Head::notify`] for what everyone has to hear who asked, those that
    /// share their work too: that nothing more comes, for one.
    pub fn notify_all(&self, events: PollEvents) {
        self.call(|watchers| watchers.wake_all(events));
    }

    /// Wakes one more of those that wait with [`PollEvents::SHARED`], as the
    /// caller did and was woken for `events`, which are not used up. It either
    /// no longer watches, or `stays` as it can do nothing with what there is.
    pub fn pass_on(&self, events: PollEvents, stays: bool) {
        if !self.is_watched() {
            return;
        }
        let caller = stays.then(|| sched::current() as Arc<dyn Watcher>);
        self.call(|watchers| watchers.pass_on(caller.as_ref(), events));
    }

    /// [`Head::notify`] for work that another may do: returns whether one of
    /// those that watch goes on to see to it.
    pub fn share(&self, events: PollEvents) -> bool {
        self.call(|watchers| watchers.wake_to_share(events))
    }

    /// Adds `watcher` if there is room for it.
    fn add(&self, watcher: &Arc<dyn Watcher>, events: PollEvents, room: &mut WatcherRoom) -> bool {
        let mut watchers = self.watchers.lock();
        let is_added = watchers.add(watcher, events | ALWAYS, room);
        self.count.store(watchers.len() as u32, Ordering::Relaxed);
        is_added
    }

    #[inline]
    fn call<R>(&self, wake: impl FnOnce(&Watchers) -> R) -> R {
        let result = {
            // Who wakes up takes itself off the list first of all.
            let _kicks = smp::hold_kicks();
            let watchers = self.watchers.lock();
            // Interrupts stay masked while the lock is held, so the CPU and
            // the depth are the caller's.
            let depth = &percpu::this().echoes.depth;
            depth.store(depth.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
            let result = wake(&watchers);
            depth.store(depth.load(Ordering::Relaxed) - 1, Ordering::Relaxed);
            result
        };
        Echoes::settle();
        result
    }

    /// `notify` for a head that a watcher may announce as it is woken: an
    /// eventfd or a ring that another ring watches. What watches what may
    /// then go round in a circle, so that in a watcher this is put off until
    /// the CPU holds no head.
    pub fn echo(self: &Arc<Self>, events: PollEvents) {
        let echoes = &percpu::this().echoes;
        if echoes.depth.load(Ordering::Relaxed) == 0 {
            return self.notify(events);
        }
        echoes.put_off(self, events);
    }

    /// Blocks the calling user thread until `ready` returns a value, and
    /// checks it again whenever one of `events` is announced. `Ok(None)`
    /// once `deadline` passes; a signal interrupts the wait with `EINTR`,
    /// restarting as `restart` says. A call that must not wait fails with
    /// `EAGAIN`.
    pub fn wait<T>(
        &self,
        events: PollEvents,
        deadline: Option<Instant>,
        restart: Restart,
        ready: impl FnMut() -> Option<T>,
    ) -> Result<Option<T>, Errno> {
        self.wait_as(events, deadline.into(), Some(restart), ready)
    }

    /// [`Self::wait`] for any end.
    pub fn wait_until<T>(
        &self,
        events: PollEvents,
        end: impl Into<End>,
        restart: Restart,
        ready: impl FnMut() -> Option<T>,
    ) -> Result<Option<T>, Errno> {
        self.wait_as(events, end.into(), Some(restart), ready)
    }

    /// `wait` for a kernel thread, which no signal interrupts.
    pub fn wait_kernel<T>(
        &self,
        events: PollEvents,
        deadline: Option<Instant>,
        ready: impl FnMut() -> Option<T>,
    ) -> Option<T> {
        self.wait_as(events, deadline.into(), None, ready)
            .expect("only a signal fails a wait")
    }

    fn wait_as<T>(
        &self,
        events: PollEvents,
        end: End,
        restart: Option<Restart>,
        mut ready: impl FnMut() -> Option<T>,
    ) -> Result<Option<T>, Errno> {
        if let Some(value) = ready() {
            return Ok(Some(value));
        }
        if !sched::may_wait() {
            return Err(Errno::EAGAIN);
        }
        // Not once it watches, as it may be the only one to hear of a change.
        if restart.is_some() {
            memory::settle_before_sleep();
        }
        let watcher: Arc<dyn Watcher> = sched::current();
        if self.watch(watcher.clone(), events).is_err() {
            // Nobody wakes the task, so it looks again and again.
            return sleep_until_ready(end, restart, Some(PAUSE), ready);
        }
        let result = sleep_until_ready(end, restart, None, ready);
        self.unwatch(&watcher);
        result
    }
}

/// The announcements that a CPU puts off while it makes another.
pub struct Echoes {
    /// How many heads the CPU is calling the watchers of, one inside another.
    depth: AtomicU32,
    waiting: AtomicU32,
    /// Further up the stack, the CPU makes those that wait.
    is_settling: AtomicBool,
    queue: IrqSpinLock<VecDeque<(Arc<Head>, PollEvents)>>,
}

impl Echoes {
    pub(crate) const fn new() -> Echoes {
        Echoes {
            depth: AtomicU32::new(0),
            waiting: AtomicU32::new(0),
            is_settling: AtomicBool::new(false),
            queue: IrqSpinLock::new(VecDeque::new()),
        }
    }

    fn put_off(&self, head: &Arc<Head>, events: PollEvents) {
        let mut queue = self.queue.lock();
        let same = queue.iter_mut().find(|(other, _)| Arc::ptr_eq(other, head));
        match same {
            Some((_, others)) => *others = *others | events,
            None => queue.push_back((head.clone(), events)),
        }
        self.waiting.store(queue.len() as u32, Ordering::Relaxed);
    }

    fn next(&self) -> Option<(Arc<Head>, PollEvents)> {
        let mut queue = self.queue.lock();
        let next = queue.pop_front();
        self.waiting.store(queue.len() as u32, Ordering::Relaxed);
        next
    }

    /// Makes the announcements that the calling CPU has put off, unless it
    /// still holds a head.
    fn settle() {
        let echoes = &percpu::this().echoes;
        // Looks again at the end: an interrupt may have put one off after the
        // last was made.
        while echoes.waiting.load(Ordering::Relaxed) > 0
            && echoes.depth.load(Ordering::Relaxed) == 0
            && !echoes.is_settling.swap(true, Ordering::Relaxed)
        {
            while let Some((head, events)) = echoes.next() {
                head.notify(events);
            }
            echoes.is_settling.store(false, Ordering::Relaxed);
        }
    }
}

impl Default for Head {
    fn default() -> Self {
        Self::new()
    }
}

impl PollHead for Head {
    fn watch(&self, watcher: Arc<dyn Watcher>, events: PollEvents) -> Result<(), Errno> {
        let mut room = WatcherRoom::new();
        while !self.add(&watcher, events, &mut room) {
            room.make()?;
        }
        fence(Ordering::SeqCst);
        Ok(())
    }

    fn change(&self, watcher: &Arc<dyn Watcher>, events: PollEvents) {
        self.watchers.lock().change(watcher, events | ALWAYS);
        fence(Ordering::SeqCst);
    }

    fn unwatch(&self, watcher: &Arc<dyn Watcher>) {
        let mut watchers = self.watchers.lock();
        watchers.remove(watcher);
        self.count.store(watchers.len() as u32, Ordering::Relaxed);
    }
}

impl Watcher for Task {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        self.set_woken();
        sched::wake(&self);
    }

    /// A task that has looked at what it waits for and not yet left the
    /// wait would not look again, so only one that sleeps counts.
    fn wake_to_share(self: Arc<Self>, _events: PollEvents) -> bool {
        let goes_on = self.set_woken_to_share();
        sched::wake(&self);
        goes_on
    }
}

/// Blocks the calling task, which already watches every head that can
/// make `ready` change, until `ready` returns a value. `Ok(None)` once
/// `deadline` passes. With `restart`, a signal interrupts the wait with
/// `EINTR`, and the task holds nothing; without, only for a kernel thread,
/// nothing does.
pub fn block<T>(
    deadline: Option<Instant>,
    restart: Option<Restart>,
    ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    block_until(deadline, restart, ready)
}

/// [`block`] for any end.
pub fn block_until<T>(
    end: impl Into<End>,
    restart: Option<Restart>,
    ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    if restart.is_some() {
        memory::settle_before_sleep();
    }
    sleep_until_ready(end.into(), restart, None, ready)
}

/// How long a task sleeps that there was no memory to watch with, before it
/// looks again.
pub const PAUSE: Duration = Duration::from_millis(10);

/// Sleeps until `ready` returns a value, which it looks at whenever the task
/// is woken, and after each `pause`.
fn sleep_until_ready<T>(
    end: End,
    restart: Option<Restart>,
    pause: Option<Duration>,
    ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    sched::with_current(|task| block_as(task, end, restart, pause, ready))
}

/// [`sleep_until_ready`] for `task`, which is the caller.
fn block_as<T>(
    task: &Task,
    end: End,
    restart: Option<Restart>,
    pause: Option<Duration>,
    mut ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    let end = match restart {
        Some(restart) => end.changed(|at| signal::deadline_of(restart, at)),
        None => end,
    };
    let interrupted = || restart.is_some() && signal::pending();
    loop {
        // Cleared before the check, so a wake during the check is kept.
        task.take_woken();
        if let Some(value) = ready() {
            return Ok(Some(value));
        }
        if end.instant().is_some_and(|at| time::now() >= at) {
            return Ok(None);
        }
        if let Some(restart) = restart.filter(|_| interrupted()) {
            return Err(signal::interrupted_until(restart, end.instant()));
        }
        let soon = pause.map(|pause| time::now() + pause);
        let soon = soon.filter(|&soon| end.instant().is_none_or(|at| soon < at));
        let until = soon.map_or(end, |soon| Some(soon).into());
        task.set_dozing(true);
        wall::sleep_until_woken(until, || task.is_woken() || interrupted());
        task.set_dozing(false);
    }
}
