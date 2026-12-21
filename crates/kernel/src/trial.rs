//! A boot on trial: `epitaph.trial=SECONDS` on the command line resets the
//! machine that long after the kernel started, unless a 0 is written to
//! `/proc/sys/kernel/epitaph_trial` first. With a boot entry that is chosen
//! for one boot only, a machine that nobody can reach goes back by itself to
//! the system it ran before.
//!
//! The reset comes from the timer interrupt, so it needs no task to run,
//! PID 1 least of all. It syncs nothing. A service manager that wants a
//! clean end restarts the machine before the time is up.

use alloc::{format, string::String, sync::Arc};
use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use crate::{
    cmdline, console, fatal, power,
    sched::timer::{self, Expiry, TimerKey},
    time::{self, Instant},
};

/// When the machine resets, in nanoseconds of the monotonic clock, or 0.
static DEADLINE: AtomicU64 = AtomicU64::new(0);

/// Resets the machine if this is still the deadline once it has come.
struct Deadline(Instant);

impl Expiry for Deadline {
    fn expire(self: Arc<Self>, _: TimerKey) {
        if DEADLINE.load(Ordering::Relaxed) != self.0.as_nanos() {
            return;
        }
        fatal::stop_others();
        let _console = console::hold();
        console::print_unlocked(format_args!(
            "Epitaph resets, as nobody confirmed this boot in time\n"
        ));
        power::reset()
    }
}

/// Takes `epitaph.trial=` from the command line, and says whether this boot
/// is on trial.
pub(crate) fn init() -> bool {
    let seconds = cmdline::value("epitaph.trial").and_then(|text| text.parse::<u32>().ok());
    let Some(seconds) = seconds.filter(|&seconds| seconds > 0) else {
        return false;
    };
    let deadline = Instant::from_nanos(0) + Duration::from_secs(seconds.into());
    DEADLINE.store(deadline.as_nanos(), Ordering::Relaxed);
    true
}

/// Has the calling CPU watch the deadline. Each does at boot, as one that
/// hangs with its interrupts masked cannot.
pub(crate) fn watch() {
    let deadline = Instant::from_nanos(DEADLINE.load(Ordering::Relaxed));
    if deadline.as_nanos() != 0 {
        timer::arm(deadline, Arc::new(Deadline(deadline)));
    }
}

/// `/proc/sys/kernel/epitaph_trial`: the seconds that are left, rounded up,
/// or 0 for a boot that goes on.
pub(crate) fn left() -> String {
    let deadline = Instant::from_nanos(DEADLINE.load(Ordering::Relaxed));
    let left = deadline.saturating_duration_since(time::now());
    format!("{}\n", left.as_nanos().div_ceil(1_000_000_000))
}

/// Gives the boot `seconds` from now, or ends the trial with 0. The CPU
/// that runs this watches the new deadline.
pub(crate) fn set(seconds: u32) {
    let deadline = match seconds {
        0 => 0,
        _ => (time::now() + Duration::from_secs(seconds.into())).as_nanos(),
    };
    DEADLINE.store(deadline, Ordering::Relaxed);
    watch();
}
