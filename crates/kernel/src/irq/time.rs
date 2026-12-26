//! The time a CPU spends on interrupts, for `/proc/stat`.
//!
//! An interrupt counts as one from when it came until the CPU goes back to
//! what it did. What Linux leaves for later and Epitaph does at once, a pass
//! over received packets and kernel timers, counts as deferred work instead.
//! The time an interrupt came is read for the random number generator too.
//!
//! Interrupts take no part in how tasks share the CPU. So a driver whose work
//! can wait asks [`starve_a_task`] whether to leave it to a thread, which does.

use core::{
    cell::Cell,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};

use crate::{
    arch::{CurrentArch, Platform},
    percpu, time,
};

/// How much more of a CPU than its tasks interrupts may have.
const MOST: Duration = Duration::from_millis(1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Handler,
    Deferred,
}

/// What a CPU spent on interrupts since it came up. Only that CPU changes
/// it, with interrupts masked.
pub(crate) struct Served {
    /// What the CPU does for the interrupt it serves, or that it serves none, and
    /// since when.
    part: Cell<Option<Part>>,
    since: Cell<u64>,
    /// Clock ticks in each [`Part`].
    ticks: [AtomicU64; 2],
    /// By how much interrupts are ahead of the tasks, which catch up in between.
    lead: Cell<u64>,
}

/// Nanoseconds in the handlers of interrupts and in deferred work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Times {
    pub handlers: u64,
    pub deferred: u64,
}

impl Served {
    pub(crate) const fn new() -> Served {
        Served {
            part: Cell::new(None),
            since: Cell::new(0),
            ticks: [const { AtomicU64::new(0) }; 2],
            lead: Cell::new(0),
        }
    }

    /// An interrupt came when the clock read `now`, to a CPU that runs a task
    /// or `is_idle`.
    #[inline]
    pub(super) fn enter(&self, now: u64, is_idle: bool) {
        let ran = now.saturating_sub(self.since.replace(now));
        let lead = if is_idle { 0 } else { self.lead.get() };
        self.lead.set(lead.saturating_sub(ran));
        self.part.set(Some(Part::Handler));
    }

    /// The CPU is through with the interrupt.
    #[inline]
    pub(super) fn leave(&self) {
        self.turn(None);
    }

    fn turn(&self, to: Option<Part>) {
        let now = CurrentArch::timing();
        if let Some(part) = self.part.replace(to) {
            let ticks = &self.ticks[part as usize];
            let spent = now.saturating_sub(self.since.replace(now));
            ticks.store(ticks.load(Relaxed) + spent, Relaxed);
            self.lead.set(self.lead.get() + spent);
        }
    }

    pub(crate) fn times(&self) -> Times {
        let [handlers, deferred] = self
            .ticks
            .each_ref()
            .map(|ticks| time::ticks_to_nanos(ticks.load(Relaxed)));
        Times { handlers, deferred }
    }

    /// Nanoseconds in all.
    pub(crate) fn total(&self) -> u64 {
        let [handlers, deferred] = &self.ticks;
        time::ticks_to_nanos(handlers.load(Relaxed) + deferred.load(Relaxed))
    }
}

/// Whether interrupts have had more of the calling CPU, which serves one, than
/// they may beside the task that it runs. A task that calls this starves nobody:
/// it takes part in how tasks share the CPU.
pub(crate) fn starve_a_task() -> bool {
    // Without the stack a task would read what an interrupt may change.
    let served = &percpu::this().served;
    if !super::on_stack() || served.part.get().is_none() {
        return false;
    }
    let spent = CurrentArch::timing().saturating_sub(served.since.get());
    time::ticks_to_nanos(served.lead.get() + spent) > MOST.as_nanos() as u64
}

/// The interrupt that the caller serves, if it does, comes to work that
/// counts as deferred.
#[inline]
pub(crate) fn defer() {
    switch(Part::Handler, Part::Deferred);
}

/// That work is done, and the handler goes on.
pub(crate) fn resume() {
    switch(Part::Deferred, Part::Handler);
}

fn switch(from: Part, to: Part) {
    // A task may move to another CPU here, but is on the interrupt stack
    // of none unless it masked interrupts.
    if !super::on_stack() {
        return;
    }
    let served = &percpu::this().served;
    if served.part.get() == Some(from) {
        served.turn(Some(to));
    }
}
