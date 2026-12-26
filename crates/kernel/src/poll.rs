//! Readiness. Every file whose readiness changes owns a `Head`: the
//! watchers of that file, each with the events it asked about. A change
//! calls `notify` with the events it may have made ready, which reaches
//! only the watchers of that file that asked about one of them.
//!
//! A watcher is a task that blocks in `poll`, `select` or a call on the
//! file itself, or an `epoll` interest. Each brings its place among the
//! watchers along, a task on its stack, so a head never allocates anything.

use alloc::sync::Arc;
use core::{
    pin::{pin, Pin},
    sync::atomic::{fence, AtomicBool, AtomicU32, Ordering},
};

use abi::Errno;
use line::{Line, Place};
use vfs::{PollEvents, PollHead, WatchPlace, Watcher, Watchers};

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
    /// The events that a CPU has yet to announce, as it put that off. Others
    /// that put some off meanwhile leave them to it.
    put_off: AtomicU32,
    /// Among those that this CPU has yet to announce.
    place: Place<Arc<Head>>,
}

impl Head {
    pub const fn new() -> Head {
        Head {
            watchers: IrqSpinLock::new(Watchers::new()),
            count: AtomicU32::new(0),
            put_off: AtomicU32::new(0),
            place: Place::new(),
        }
    }

    fn place(self: &Arc<Self>) -> Pin<&Place<Arc<Head>>> {
        // SAFETY: it is in an `Arc`, which nobody takes a head out of.
        unsafe { Pin::new_unchecked(&self.place) }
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
    /// the CPU holds no head, or until another one does that put off the same
    /// head before. `events` are not empty.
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
        let place = pin!(WatchPlace::new());
        let place = place.as_ref();
        self.watch(place, watcher, events);
        let result = sleep_until_ready(end, restart, ready);
        self.unwatch(place);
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
    queue: IrqSpinLock<Line<Arc<Head>>>,
}

impl Echoes {
    pub(crate) const fn new() -> Echoes {
        Echoes {
            depth: AtomicU32::new(0),
            waiting: AtomicU32::new(0),
            is_settling: AtomicBool::new(false),
            queue: IrqSpinLock::new(Line::new()),
        }
    }

    fn put_off(&self, head: &Arc<Head>, events: PollEvents) {
        if head.put_off.fetch_or(events.0, Ordering::AcqRel) != 0 {
            return;
        }
        let mut queue = self.queue.lock();
        queue.push(head.place(), head.clone());
        self.waiting.store(queue.len() as u32, Ordering::Relaxed);
    }

    fn next(&self) -> Option<(Arc<Head>, PollEvents)> {
        let head = {
            let mut queue = self.queue.lock();
            let next = queue.take_first();
            self.waiting.store(queue.len() as u32, Ordering::Relaxed);
            next?
        };
        // Only now, as whoever puts it off from here on needs its place.
        let events = head.put_off.swap(0, Ordering::AcqRel);
        Some((head, PollEvents(events)))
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
    fn watch(&self, place: Pin<&WatchPlace>, watcher: Arc<dyn Watcher>, events: PollEvents) {
        {
            let mut watchers = self.watchers.lock();
            watchers.add(place, watcher, events | ALWAYS);
            self.count.store(watchers.len() as u32, Ordering::Relaxed);
        }
        fence(Ordering::SeqCst);
    }

    fn unwatch(&self, place: Pin<&WatchPlace>) {
        // It goes after the lock, as it may be the last reference.
        let _left = {
            let mut watchers = self.watchers.lock();
            let left = watchers.remove(place);
            self.count.store(watchers.len() as u32, Ordering::Relaxed);
            left
        };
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
    sleep_until_ready(end.into(), restart, ready)
}

fn sleep_until_ready<T>(
    end: End,
    restart: Option<Restart>,
    ready: impl FnMut() -> Option<T>,
) -> Result<Option<T>, Errno> {
    sched::with_current(|task| block_as(task, end, restart, ready))
}

/// [`sleep_until_ready`] for `task`, which is the caller.
fn block_as<T>(
    task: &Task,
    end: End,
    restart: Option<Restart>,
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
        task.set_dozing(true);
        wall::sleep_until_woken(end, || task.is_woken() || interrupted());
        task.set_dozing(false);
    }
}
