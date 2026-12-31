//! The events that are for one thread, or for one CPU.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    mem,
    sync::atomic::{AtomicBool, Ordering},
};

use ::perf::{Flags, Occurs};
use abi::Errno;

use super::{sample::Moment, Event};
use crate::{
    mm::asked,
    sched::{self, Task},
    sync::IrqSpinLock,
    time,
};

/// The most events for one thread or CPU. Each task switch goes over them with
/// interrupts masked.
const MOST: usize = 2048;

/// Whose events they are.
#[derive(Clone, Copy)]
pub(super) enum Whose<'a> {
    Thread(&'a Task),
    Cpu(usize),
}

impl Whose<'_> {
    /// Has the scheduler tell of each switch from or to the thread, or on the
    /// CPU, or no more. Returns where the thread runs, or the CPU.
    fn follow(self, follows: bool) -> Option<usize> {
        match self {
            Whose::Thread(task) => sched::follow_task(task, follows),
            Whose::Cpu(cpu) => {
                sched::follow_cpu(cpu, follows);
                Some(cpu)
            }
        }
    }
}

pub struct Watched {
    state: IrqSpinLock<State>,
    /// Whether there are events, so that who makes a thread, runs a program or
    /// ends takes no lock to find out.
    any: AtomicBool,
    /// A closed one is among them, which is for the thread itself to drop.
    stale: AtomicBool,
}

/// Threads that inherited the same ones have them in common.
pub(super) type Events = Arc<Vec<Arc<Event>>>;

struct State {
    events: Option<Events>,
    /// The CPU on which they count. While the thread runs that is its own, and
    /// none before the scheduler told of the switch to it.
    on: Option<usize>,
    /// Those that the thread opened, whoever they are for.
    opened: Vec<Weak<Event>>,
    /// The thread has ended.
    is_over: bool,
}

impl State {
    fn events(&self) -> impl Iterator<Item = &Arc<Event>> {
        self.events.iter().flat_map(|events| events.iter())
    }

    /// Whether the list is still `events`, which the caller holds, so that no
    /// other one can be at its place.
    fn has(&self, events: &Option<Events>) -> bool {
        self.events.as_ref().map(Arc::as_ptr) == events.as_ref().map(Arc::as_ptr)
    }
}

impl Watched {
    pub const fn new() -> Watched {
        Watched {
            state: IrqSpinLock::new(State {
                events: None,
                on: None,
                opened: Vec::new(),
                is_over: false,
            }),
            any: AtomicBool::new(false),
            stale: AtomicBool::new(false),
        }
    }

    #[inline]
    pub(super) fn has_any(&self) -> bool {
        self.any.load(Ordering::Relaxed)
    }

    #[inline]
    pub(super) fn is_stale(&self) -> bool {
        self.stale.load(Ordering::Relaxed)
    }

    /// Adds `event`, which counts from here on. `ESRCH` if the thread has ended.
    pub(super) fn add(&self, whose: Whose, event: &Arc<Event>) -> Result<(), Errno> {
        loop {
            // The list that there will be is made without the lock, and goes in
            // if the one that it is made from is still there.
            let old = self.events()?;
            let events = old.iter().flat_map(|events| events.iter());
            let count = old.as_ref().map_or(0, |events| events.len());
            if count >= MOST {
                return Err(Errno::ENOSPC);
            }
            let new = asked::list(count + 1, events.chain([event]).cloned())?;
            let new = Arc::new(new);
            let mut state = self.state.lock();
            if state.is_over {
                return Err(Errno::ESRCH);
            }
            if !state.has(&old) {
                continue;
            }
            state.events = Some(new);
            if !self.any.swap(true, Ordering::Relaxed) {
                state.on = whose.follow(true);
            }
            if let Whose::Thread(_) = whose {
                event.gain_thread();
            }
            if let Some(cpu) = state.on {
                event.arrive(cpu, time::now().as_nanos());
            }
            return Ok(());
        }
    }

    /// Those that there are. `ESRCH` if the thread has ended.
    fn events(&self) -> Result<Option<Events>, Errno> {
        let state = self.state.lock();
        match state.is_over {
            true => Err(Errno::ESRCH),
            false => Ok(state.events.clone()),
        }
    }

    /// Keeps only the events that `keeps` says. No other counts here from then
    /// on.
    pub(super) fn retain(&self, whose: Whose, keeps: impl Fn(&Arc<Event>) -> bool) {
        // As in `add`. The events that go do so once the lock is free, too.
        while let Ok(Some(old)) = self.events() {
            let (kept, gone): (Vec<_>, Vec<_>) = old.iter().cloned().partition(&keeps);
            if gone.is_empty() {
                return;
            }
            let new = (!kept.is_empty()).then(|| Arc::new(kept));
            let old = Some(old);
            let mut state = self.state.lock();
            if !state.has(&old) {
                continue;
            }
            if let Some(cpu) = state.on {
                let now = time::now().as_nanos();
                gone.iter().for_each(|event| event.leave(cpu, now));
            }
            if new.is_none() {
                self.any.store(false, Ordering::Relaxed);
                state.on = None;
                whose.follow(false);
            }
            state.events = new;
            drop(state);
            if let Whose::Thread(_) = whose {
                gone.iter().for_each(|event| event.lose_thread());
            }
            return;
        }
    }

    /// Runs `f` on each event.
    pub(super) fn each(&self, f: impl Fn(&Event)) {
        if self.has_any() {
            self.state.lock().events().for_each(|event| f(event));
        }
    }

    /// The thread leaves the CPU that it ran on, at `moment`.
    pub(super) fn leave(&self, moment: &Moment<'_>) {
        let mut state = self.state.lock();
        let Some(cpu) = state.on.take() else {
            return;
        };
        for event in state.events() {
            event.count(Occurs::Switch, moment);
            event.leave(cpu, moment.now);
        }
    }

    /// The thread is about to run on the CPU of `moment`, and ran on another one
    /// last if it `has_moved`. Returns whether it has something to drop.
    pub(super) fn arrive(&self, moment: &Moment<'_>, has_moved: bool) -> bool {
        let cpu = moment.cpu;
        let mut state = self.state.lock();
        // An event may have come since the switch began, and counts already.
        if state.events.is_none() || state.on.replace(cpu).is_some() {
            return false;
        }
        let mut is_stale = false;
        for event in state.events() {
            event.arrive(cpu, moment.now);
            if has_moved {
                event.count(Occurs::Migration, moment);
            }
            is_stale |= event.is_closed();
        }
        is_stale && !self.stale.swap(true, Ordering::Relaxed)
    }

    /// Counts what happens to the calling thread, or on the calling CPU, at
    /// `moment`.
    pub(super) fn count(&self, what: Occurs, moment: &Moment<'_>) {
        let state = self.state.lock();
        state.events().for_each(|event| event.count(what, moment));
    }

    /// Those that a new thread inherits from this one. `is_thread` says whether it
    /// is one more thread of the same process.
    pub(super) fn heritage(&self, is_thread: bool) -> Result<Option<Events>, Errno> {
        let Ok(Some(events)) = self.events() else {
            return Ok(None);
        };
        let passes = |event: &&Arc<Event>| event.is_inherited(is_thread);
        let count = events.iter().filter(passes).count();
        if count == 0 || count == events.len() {
            return Ok((count > 0).then_some(events));
        }
        let some = asked::list(count, events.iter().filter(passes).cloned())?;
        Ok(Some(Arc::new(some)))
    }

    /// Gives the thread of `task`, which has yet to run, `events`.
    pub(super) fn take_over(&self, task: &Task, events: Events) {
        events.iter().for_each(|event| event.gain_thread());
        self.state.lock().events = Some(events);
        self.any.store(true, Ordering::Relaxed);
        Whose::Thread(task).follow(true);
    }

    pub(super) fn exec(&self, task: &Task, is_guarded: bool) {
        self.retain(Whose::Thread(task), |event| {
            !is_guarded && !event.attr.has(Flags::REMOVE_ON_EXEC)
        });
        // Not under the lock, which comes before those of the event.
        let events = self.state.lock().events.clone();
        for event in events.iter().flat_map(|events| events.iter()) {
            event.start_with_exec();
        }
    }

    /// The thread ends, and nothing more counts for it.
    pub(super) fn end(&self, task: &Task) {
        let mut state = self.state.lock();
        state.is_over = true;
        let opened = mem::take(&mut state.opened);
        let events = state.events.take();
        if let Some(events) = &events {
            if let Some(cpu) = state.on.take() {
                let now = time::now().as_nanos();
                events.iter().for_each(|event| event.leave(cpu, now));
            }
            self.any.store(false, Ordering::Relaxed);
            Whose::Thread(task).follow(false);
        }
        drop(state);
        drop(opened);
        for event in events.iter().flat_map(|events| events.iter()) {
            event.forget_target(task);
        }
    }

    pub(super) fn tidy(&self, task: &Task) {
        self.stale.store(false, Ordering::Relaxed);
        self.retain(Whose::Thread(task), |event| !event.is_closed());
    }

    /// Notes that the thread, the caller, opened `event`.
    pub fn has_opened(&self, event: &Arc<Event>) {
        self.with_opened(|opened| {
            if opened.len() == opened.capacity() {
                opened.retain(|event| event.strong_count() != 0);
            }
            opened.push(Arc::downgrade(event));
        });
    }

    /// Those that the thread, the caller, opened and that are still open.
    pub(super) fn opened(&self) -> Vec<Arc<Event>> {
        self.with_opened(|opened| {
            let open = opened.iter().filter_map(Weak::upgrade);
            open.filter(|event| !event.is_closed()).collect()
        })
    }

    /// Runs `f` on what the thread, the caller, opened, without the lock. Nobody
    /// but the thread itself looks for that, so it may have it out meanwhile.
    fn with_opened<R>(&self, f: impl FnOnce(&mut Vec<Weak<Event>>) -> R) -> R {
        let mut opened = mem::take(&mut self.state.lock().opened);
        let result = f(&mut opened);
        self.state.lock().opened = opened;
        result
    }
}
