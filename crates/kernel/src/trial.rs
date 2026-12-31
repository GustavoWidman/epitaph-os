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
//! had a chance to run, so whoever finds that first gives it half a minute more,
//! or what `epitaph.watchdog-grace=SECONDS` on the command line says.
//!
//! The reset comes from the timer interrupt, so it needs no task to run,
//! PID 1 least of all. A CPU that waits for another one with its interrupts
//! masked looks at the time itself, as all of them may hang like that. The
//! reset syncs nothing. A service manager that wants a clean end restarts the
//! machine before the time is up.
//!
//! If no CPU gets to look any more, [`hardware`] resets the machine a little
//! later, on one with a timer for that.

pub(crate) mod hardware;

use alloc::{format, string::String, sync::Arc};
use core::{
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
    time::Duration,
};

use crate::{
    cmdline, console, fatal, firmware, percpu, power,
    sched::timer::{self, Expiry, TimerKey},
    time::{self, Instant},
};

/// What a paused machine gets to come back to life, unless the command line
/// says otherwise.
const GRACE: Duration = Duration::from_secs(30);

static TRIAL: Limit = Limit::new(None, "nobody confirmed this boot in time");
static WATCHDOG: Limit = Limit::new(Some(grace), "PID 1 no longer says that it runs");

/// A time at which the machine resets.
pub(crate) struct Limit {
    /// In nanoseconds of the monotonic clock, or 0 for none. The lowest bit
    /// says that the grace is used up.
    deadline: AtomicU64,
    /// Changes when the CPUs have to watch from anew. What they armed before
    /// that ends by itself.
    round: AtomicU32,
    grace: Option<fn() -> Duration>,
    reason: &'static str,
}

const GRANTED: u64 = 1;

impl Limit {
    pub(crate) const fn new(grace: Option<fn() -> Duration>, reason: &'static str) -> Limit {
        Limit {
            deadline: AtomicU64::new(0),
            round: AtomicU32::new(0),
            grace,
            reason,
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
        let is_missed = new != 0 && (old == 0 || new < old);
        if is_missed {
            self.round.fetch_add(1, Ordering::AcqRel);
        }
        is_missed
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
        let next = grace.map_or(0, |grace| (now + grace()).as_nanos() | GRANTED);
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
        let before = self.deadline.load(Ordering::Relaxed);
        if self.is_over(time::now()) {
            end(self.reason);
        }
        // It may have the grace.
        if self.deadline.load(Ordering::Relaxed) != before {
            hardware::follow();
        }
    }

    /// Has the calling CPU look once the time is up.
    fn watch(&'static self) {
        if let Some(deadline) = self.next() {
            timer::arm(deadline, Arc::new(self.watcher()));
        }
    }

    fn watch_everywhere(&'static self) {
        if let Some(deadline) = self.next() {
            timer::arm_everywhere(deadline, || Arc::new(self.watcher()));
        }
    }

    fn watcher(&'static self) -> Watcher {
        Watcher {
            limit: self,
            round: self.round.load(Ordering::Acquire),
        }
    }
}

/// The timer of one CPU that looks at a limit.
struct Watcher {
    limit: &'static Limit,
    round: u32,
}

impl Expiry for Watcher {
    fn expire(self: Arc<Self>, _: TimerKey) {
        if self.limit.round.load(Ordering::Acquire) != self.round {
            return;
        }
        self.limit.look();
        if let Some(deadline) = self.limit.next() {
            timer::arm(deadline, self);
        }
    }
}

/// The first deadline, if there is any.
#[cfg(target_arch = "x86_64")]
fn next() -> Option<Instant> {
    [&TRIAL, &WATCHDOG]
        .into_iter()
        .filter_map(Limit::next)
        .min()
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
    {
        let _console = console::hold();
        console::print_unlocked(format_args!("Epitaph resets, as {reason}\n"));
    }
    console::finish_report();
    firmware::crash::keep();
    power::reset()
}

/// The grace of the watchdog.
fn grace() -> Duration {
    cmdline::seconds("epitaph.watchdog-grace").unwrap_or(GRACE)
}

/// The seconds of `epitaph.trial=` on the command line, if this boot is on
/// trial.
pub(crate) fn asked() -> Option<u32> {
    let seconds = cmdline::value("epitaph.trial")?.parse().ok();
    seconds.filter(|&seconds| seconds > 0)
}

/// Whether a kernel with the command line `text` sets a limit.
pub(crate) fn is_limited(text: &[u8]) -> bool {
    let text = core::str::from_utf8(text).unwrap_or_default();
    ["epitaph.trial", "epitaph.watchdog"].iter().any(|key| {
        let seconds = cmdline::value_in(text, key).and_then(|value| value.parse::<u32>().ok());
        seconds.is_some_and(|seconds| seconds > 0)
    })
}

/// Starts the trial of this boot, if it is on one. Runs once the clock does,
/// which may go on from another kernel and be past any number of seconds.
pub(crate) fn begin() {
    if let Some(seconds) = asked() {
        TRIAL.set(seconds, time::now());
    }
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
    set_limit(&TRIAL, seconds);
}

fn set_limit(limit: &'static Limit, seconds: u32) {
    if limit.set(seconds, time::now()) {
        limit.watch_everywhere();
    }
    hardware::follow();
    hardware::renew();
}

/// `/proc/sys/kernel/epitaph_watchdog`: the seconds that are left, rounded up,
/// or 0 while nothing has to be written.
pub(crate) fn watchdog_left() -> String {
    format!("{}\n", WATCHDOG.left())
}

/// Resets the machine in `seconds`, unless this is called again before, or
/// never with 0.
pub(crate) fn set_watchdog(seconds: u32) {
    set_limit(&WATCHDOG, seconds);
}

/// Drops every deadline, for a machine that is told to stay down.
pub(crate) fn call_off() {
    set(0);
    set_watchdog(0);
    hardware::settle();
}
