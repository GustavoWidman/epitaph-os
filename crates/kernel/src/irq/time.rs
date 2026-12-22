//! The time a CPU spends on interrupts, for `/proc/stat`.
//!
//! An interrupt counts as one from when it came until the CPU goes back to
//! what it did. What Linux leaves for later and Epitaph does at once, a pass
//! over received packets and kernel timers, counts as deferred work instead.
//! The time an interrupt came is read for the random number generator too.

use core::{
    cell::Cell,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use crate::{
    arch::{CurrentArch, Platform},
    percpu, time,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Handler,
    Deferred,
}

/// What a CPU spent on interrupts since it came up. Only that CPU changes
/// it, with interrupts masked.
pub(crate) struct Served {
    /// What the CPU does for the interrupt it serves, and since when.
    part: Cell<Option<Part>>,
    since: Cell<u64>,
    /// Clock ticks in each [`Part`].
    ticks: [AtomicU64; 2],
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
        }
    }

    /// An interrupt came when the clock read `now`.
    #[inline]
    pub(super) fn enter(&self, now: u64) {
        self.since.set(now);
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
