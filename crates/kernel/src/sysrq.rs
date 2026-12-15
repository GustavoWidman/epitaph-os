//! Commands to the kernel itself, as Linux's SysRq takes them: the key of
//! one written to `/proc/sysrq-trigger`, or typed on the serial console
//! within five seconds after a break. Those run in the receive interrupt, so
//! they work while no task gets to run.

use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use crate::{console, power, sched, time};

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
    match key {
        b'b' => power::reset(),
        b'c' => panic!("a crash, as asked"),
        b'o' => power::power_off(),
        b't' => console::with_output(|out| sched::report::write(out)),
        _ => console::with_output(|out| writeln!(out, "{HELP}")),
    }
}

const HELP: &str = "Epitaph sysrq: t shows what every task is doing, b resets the machine \
    without syncing its disks, o turns it off so, c crashes the kernel";

/// `/proc/sysrq-trigger`: carries out the command of the first byte.
pub(crate) fn trigger(text: &[u8]) -> vfs::Result<()> {
    if let Some(&key) = text.first() {
        run(key);
    }
    Ok(())
}
