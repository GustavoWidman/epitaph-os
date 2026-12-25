//! Deadlines after which the machine resets, for one that nobody can reach.
//!
//! A boot on trial: `epitaph.trial=SECONDS` on the command line resets the
//! machine that long after the kernel started, unless a 0 is written to
//! `/proc/sys/kernel/epitaph_trial` first. With a boot entry that is chosen
//! for one boot only, a machine that nobody can reach goes back by itself to
//! the system it ran before.
//!
//! The watchdog: once a number of seconds is written to
//! `/proc/sys/kernel/epitaph_watchdog`, the machine resets that long after,
//! unless it is written again or a 0 ends it. PID 1 does so from its main
//! loop. A virtual machine that was paused may find the time over before PID 1
//! had a chance to run, so whoever finds that first gives it [`GRACE`] more.
//!
//! The reset comes from the timer interrupt, so it needs no task to run,
//! PID 1 least of all. A CPU that waits for another one with its interrupts
//! masked looks at the time itself, as all of them may hang like that. The
//! reset syncs nothing. A service manager that wants a clean end restarts the
//! machine before the time is up.

use alloc::{format, string::String, sync::Arc};
use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use spin::Once;

use crate::{
    cmdline, console, fatal,
    percpu::{self, PerCpu, MAX_CPUS},
    power, sched,
    sched::timer::{self, Expiry, Slot, TimerKey},
    time::{self, Instant},
};

/// What a paused machine gets to come back to life.
const GRACE: Duration = Duration::from_secs(30);

static TRIAL: Limit = Limit::new(None, "nobody confirmed this boot in time");
static WATCHDOG: Limit = Limit::new(Some(GRACE), "PID 1 no longer says that it runs");

/// A time at which the machine resets.
pub(crate) struct Limit {
    /// In nanoseconds of the monotonic clock, or 0 for none. The lowest bit
    /// says that the grace is used up.
    deadline: AtomicU64,
    grace: Option<Duration>,
    reason: &'static str,
    /// The timer of each CPU that watches.
    watchers: [Once<Arc<Watcher>>; MAX_CPUS],
}

const GRANTED: u64 = 1;

impl Limit {
    pub(crate) const fn new(grace: Option<Duration>, reason: &'static str) -> Limit {
        Limit {
            deadline: AtomicU64::new(0),
            grace,
            reason,
            watchers: [const { Once::new() }; MAX_CPUS],
        }
    }

    /// The deadline is `seconds` from `now`, or there is none with 0. Returns
    /// whether the CPUs have to watch from anew, as they do not look at the
    /// time before the last deadline.
    pub(crate) fn set(&self, seconds: u32, now: Instant) -> bool {
        let new = match seconds {
            0 => 0,
            _ => (now + Duration::from_secs(seconds.into())).as_nanos() & !GRANTED,
        };
        let old = self.deadline.swap(new, Ordering::AcqRel);
        new != 0 && (old == 0 || new < old)
    }

    /// When to look again, if ever.
    pub(crate) fn next(&self) -> Option<Instant> {
        let deadline = self.deadline.load(Ordering::Acquire);
        (deadline != 0).then(|| Instant::from_nanos(deadline))
    }

    /// Whether the machine is to reset, which one CPU alone gets to hear, and
    /// only once: the end itself waits for locks.
    pub(crate) fn is_over(&self, now: Instant) -> bool {
        let deadline = self.deadline.load(Ordering::Acquire);
        if deadline == 0 || now.as_nanos() < deadline {
            return false;
        }
        let grace = self.grace.filter(|_| deadline & GRANTED == 0);
        let next = grace.map_or(0, |grace| (now + grace).as_nanos() | GRANTED);
        let exchange =
            self.deadline
                .compare_exchange(deadline, next, Ordering::AcqRel, Ordering::Relaxed);
        exchange.is_ok() && grace.is_none()
    }

    /// The seconds that are left, rounded up.
    fn left(&self) -> u64 {
        let left = self
            .next()
            .map(|deadline| deadline.saturating_duration_since(time::now()));
        left.unwrap_or_default().as_nanos().div_ceil(1_000_000_000) as u64
    }

    /// Resets the machine if the time is up.
    fn look(&self) {
        if self.is_over(time::now()) {
            end(self.reason);
        }
    }

    /// Has the calling CPU look once the time is up.
    fn watch(&'static self) {
        let cpu = percpu::this();
        self.watcher(cpu).arm(cpu);
    }

    fn watch_everywhere(&'static self) {
        for cpu in percpu::all() {
            self.watcher(cpu).arm(cpu);
        }
        // Each sets its own timer for what it has.
        sched::rearm_timers();
    }

    fn watcher(&'static self, cpu: &PerCpu) -> &'static Arc<Watcher> {
        let new = || {
            let slot = Slot::new();
            Arc::new(Watcher { limit: self, slot })
        };
        self.watchers[cpu.id].call_once(new)
    }
}

/// The timer of one CPU that looks at a limit.
struct Watcher {
    limit: &'static Limit,
    slot: Slot,
}

impl Watcher {
    /// Has `cpu`, whose watcher it is, look at the time that the limit says.
    fn arm(self: &Arc<Self>, cpu: &PerCpu) {
        let mut armed = None;
        // Another CPU may set an earlier one and arm this for that before it is
        // armed here for the last.
        while let Some(deadline) = self.limit.next().filter(|&next| armed != Some(next)) {
            timer::arm_on(cpu, deadline, self, |watcher| &watcher.slot);
            armed = Some(deadline);
        }
    }
}

impl Expiry for Watcher {
    fn expire(self: Arc<Self>, _: TimerKey) {
        self.limit.look();
        self.arm(percpu::this());
    }
}

/// How often a CPU comes to [`look`] before it reads the clock, which takes
/// longer than a turn of the loops that do.
const TURNS: u32 = 1024;

/// Resets the machine if its time is up. Every loop calls it that spins with
/// interrupts masked.
#[inline]
pub(crate) fn look() {
    let limits = [&TRIAL, &WATCHDOG];
    if limits
        .iter()
        .all(|limit| limit.deadline.load(Ordering::Relaxed) == 0)
    {
        return;
    }
    let looks = &percpu::this().looks;
    let turn = looks.load(Ordering::Relaxed).wrapping_add(1);
    looks.store(turn, Ordering::Relaxed);
    if turn.is_multiple_of(TURNS) && time::runs() {
        limits.iter().for_each(|limit| limit.look());
    }
}

#[cold]
fn end(reason: &str) {
    fatal::stop_others();
    let _console = console::hold();
    console::print_unlocked(format_args!("Epitaph resets, as {reason}\n"));
    power::reset()
}

/// Takes `epitaph.trial=` from the command line, and says whether this boot
/// is on trial.
pub(crate) fn init() -> bool {
    let seconds = cmdline::value("epitaph.trial").and_then(|text| text.parse::<u32>().ok());
    let Some(seconds) = seconds.filter(|&seconds| seconds > 0) else {
        return false;
    };
    TRIAL.set(seconds, Instant::from_nanos(0));
    true
}

/// Has the calling CPU watch the trial. Each does at boot, as one that hangs
/// with its interrupts masked cannot.
pub(crate) fn watch() {
    TRIAL.watch();
}

/// `/proc/sys/kernel/epitaph_trial`: the seconds that are left, rounded up,
/// or 0 for a boot that goes on.
pub(crate) fn left() -> String {
    format!("{}\n", TRIAL.left())
}

/// Gives the boot `seconds` from now, or ends the trial with 0.
pub(crate) fn set(seconds: u32) {
    if TRIAL.set(seconds, time::now()) {
        TRIAL.watch_everywhere();
    }
}

/// `/proc/sys/kernel/epitaph_watchdog`: the seconds that are left, rounded up,
/// or 0 while nothing has to be written.
pub(crate) fn watchdog_left() -> String {
    format!("{}\n", WATCHDOG.left())
}

/// Resets the machine in `seconds`, unless this is called again before, or
/// never with 0.
pub(crate) fn set_watchdog(seconds: u32) {
    if WATCHDOG.set(seconds, time::now()) {
        WATCHDOG.watch_everywhere();
    }
}

/// Drops every deadline, for a machine that is told to stay down.
pub(crate) fn call_off() {
    set(0);
    set_watchdog(0);
}
