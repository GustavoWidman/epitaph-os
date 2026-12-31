use alloc::sync::Arc;
use core::{
    sync::atomic::{fence, AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use spin::Once;
use watchdog::{Function, Watchdog};

use super::Next;
use crate::{
    arch::x86_64::Chipset,
    cmdline, log, pci,
    sched::timer::{self, Expiry, TimerKey},
    sync::IrqSpinLock,
    time::{self, Instant},
};

/// How long after the kernel's deadline the machine resets at the earliest.
const MARGIN: Duration = Duration::from_secs(10);
/// What the kernel gets where nobody sets the time again: for the report of a
/// failure, whose last lines the firmware may take seconds to keep, and for the
/// way into the next kernel until that knows its own limits.
const LAST: Duration = Duration::from_secs(60);

/// Where a timer that is known has its function, on the first bus.
const PLACES: [(u8, u8); 3] = [(31, 0), (31, 4), (20, 0)];

static TIMER: Once<Watchdog<Chipset>> = Once::new();
/// Held by who sets the timer to the deadlines. Nobody waits for it, as a CPU
/// may look at the time while it waits for another lock with interrupts masked.
static TURN: IrqSpinLock<()> = IrqSpinLock::new(());
/// A deadline changed that whoever has [`TURN`] may have missed.
static IS_STALE: AtomicBool = AtomicBool::new(false);
/// The last kernel left the timer running, and its deadlines are not known yet.
static IS_LEFT: AtomicBool = AtomicBool::new(false);
/// The timer has its last time, whatever the deadlines are.
static IS_LAST: AtomicBool = AtomicBool::new(false);
/// The timers of the CPUs that [`renew`] armed, or 0 while there are none.
static ROUND: AtomicU32 = AtomicU32::new(0);

/// Looks for a timer. One that runs has to stop if there is no deadline, unless
/// programs go on from the last kernel, whose deadlines come later.
pub(crate) fn find(goes_on: bool) {
    let mut found = PLACES.iter().filter_map(|&(device, function)| {
        let function = pci::on_first_bus(device, function)?;
        let kind = Function {
            vendor: function.vendor,
            id: function.device,
            revision: function.revision(),
            class: (function.class >> 8) as u16,
            device: function.address.device,
            function: function.address.function,
        };
        Watchdog::find(&kind, |offset| function.read32(offset), Chipset)
    });
    let timer = match found.next() {
        Some(Ok(timer)) => timer,
        Some(Err(why)) => {
            log!(Warning, "Epitaph cannot use the hardware watchdog: {why}");
            return;
        }
        None => return,
    };
    if timer.take_expired() {
        log!(
            Warning,
            "Epitaph found that the hardware watchdog ran out before this start: the machine \
             may have hung"
        );
    }
    let is_running = timer.is_running();
    log!(
        Info,
        "Epitaph has {} as a hardware watchdog, for at most {} s{}",
        timer.name(),
        timer.most(),
        if is_running { ", and it runs" } else { "" }
    );
    IS_LEFT.store(goes_on && is_running, Ordering::Relaxed);
    TIMER.call_once(|| timer);
    follow();
    renew();
}

/// The deadlines of the last kernel are set, if it had any.
pub(crate) fn settle() {
    IS_LEFT.store(false, Ordering::Relaxed);
    follow();
}

/// Sets the timer by the deadlines, which may have changed. Any CPU may call
/// this, whatever it holds.
pub(crate) fn follow() {
    let Some(timer) = TIMER.get() else {
        return;
    };
    IS_STALE.store(true, Ordering::Relaxed);
    loop {
        // Either this finds the lock free, or its holder finds this.
        fence(Ordering::SeqCst);
        if !IS_STALE.load(Ordering::Relaxed) {
            return;
        }
        let Some(turn) = TURN.try_lock() else {
            return;
        };
        IS_STALE.store(false, Ordering::SeqCst);
        if !IS_LAST.load(Ordering::Acquire) {
            match super::super::next() {
                Some(deadline) => set(timer, left(deadline)),
                None if IS_LEFT.load(Ordering::Relaxed) => {}
                None => stop(timer),
            }
        }
        drop(turn);
    }
}

/// How long the timer has to run for `deadline`.
fn left(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(time::now()) + MARGIN
}

fn set(timer: &Watchdog<Chipset>, time: Duration) {
    let seconds = time.as_nanos().div_ceil(1_000_000_000);
    // It allowed a reset when it was found.
    let _ = timer.set(u32::try_from(seconds).unwrap_or(u32::MAX));
}

fn stop(timer: &Watchdog<Chipset>) {
    if timer.is_running() {
        timer.stop();
    }
}

/// Has every CPU set the timer again in time if the deadline is further away
/// than it counts. Never from an interrupt or with a lock held, but from a
/// timer.
pub(crate) fn renew() {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let Some(step) = step() else {
        return;
    };
    let round = NEXT.fetch_add(1, Ordering::Relaxed).max(1);
    let is_first = ROUND.compare_exchange(0, round, Ordering::SeqCst, Ordering::SeqCst);
    if is_first.is_ok() {
        timer::arm_everywhere(time::now() + step, || Arc::new(Renewal { round }));
    }
}

/// When to set the timer again, if it does not reach the deadline.
fn step() -> Option<Duration> {
    let most = Duration::from_secs(TIMER.get()?.most().into());
    let is_far = super::super::next().is_some_and(|deadline| left(deadline) > most);
    is_far.then_some(most / 2)
}

/// The timer of one CPU for that.
struct Renewal {
    round: u32,
}

impl Expiry for Renewal {
    fn expire(self: Arc<Self>, _: TimerKey) {
        if ROUND.load(Ordering::SeqCst) != self.round {
            return;
        }
        follow();
        if let Some(step) = step() {
            timer::arm(time::now() + step, self);
            return;
        }
        let _ = ROUND.compare_exchange(self.round, 0, Ordering::SeqCst, Ordering::SeqCst);
        // Who set a deadline far away meanwhile took this round for its own.
        renew();
    }
}

/// Gives the kernel time for its report, and then the `reset_after` seconds of
/// `panic=`. A machine that is to stand still after a failure does, but only if
/// its command line says so.
pub(crate) fn fail(reset_after: i32) {
    let Some(timer) = TIMER.get().filter(|timer| timer.is_running()) else {
        return;
    };
    IS_LAST.store(true, Ordering::Release);
    if cmdline::value("panic") == Some("0") {
        return stop(timer);
    }
    let shown = Duration::from_secs(u32::try_from(reset_after).unwrap_or(0).into());
    set(timer, LAST + shown);
}

/// What the timer does until the next kernel has it.
pub(crate) struct Pause {
    runs: bool,
}

impl Pause {
    /// Says in the log what is not to be expected.
    pub(crate) fn before(next: Next) -> Self {
        let Some(timer) = TIMER.get() else {
            return Self { runs: false };
        };
        let has_limit = super::super::next().is_some();
        if !next.knows && (has_limit || timer.is_running()) {
            log!(
                Info,
                "Epitaph stops the hardware watchdog, as the next kernel does not know it"
            );
        }
        if next.knows && next.asks && !has_limit {
            log!(
                Info,
                "Epitaph starts the hardware watchdog for the next kernel, whose command line \
                 has a limit: the machine resets after {} s if that does not take it over",
                LAST.as_secs()
            );
        }
        Self {
            runs: next.knows && (has_limit || next.asks),
        }
    }

    /// Gives the next kernel its time from here on.
    pub(crate) fn begin(&self) {
        let Some(timer) = TIMER.get() else {
            return;
        };
        IS_LAST.store(true, Ordering::Release);
        match self.runs {
            true => set(timer, super::super::next().map_or(LAST, left).max(LAST)),
            false => stop(timer),
        }
    }
}
