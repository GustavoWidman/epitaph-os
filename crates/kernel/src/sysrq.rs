//! Commands to the kernel itself over the serial console, as Linux's SysRq
//! takes them: a break, then a key within five seconds. They run in the
//! receive interrupt, so they work while no task gets to run.

use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use crate::{console, sched, time};

/// How long after a break the next byte is a key.
const WINDOW: Duration = Duration::from_secs(5);

/// Until when the next byte is a key, in nanoseconds of the monotonic
/// clock.
static UNTIL: AtomicU64 = AtomicU64::new(0);

pub(crate) fn on_break() {
    UNTIL.store((time::now() + WINDOW).as_nanos(), Ordering::Relaxed);
}

/// Whether the byte that was just received is a key, which the terminal is
/// not to see.
pub(crate) fn takes_next() -> bool {
    UNTIL.load(Ordering::Relaxed) != 0 && UNTIL.swap(0, Ordering::Relaxed) > time::now().as_nanos()
}

/// Carries out the command `key` stands for.
pub(crate) fn run(key: u8) {
    console::with_output(|out| match key {
        b't' => sched::report::write(out),
        _ => writeln!(out, "Epitaph sysrq: t shows what every task is doing"),
    });
}
