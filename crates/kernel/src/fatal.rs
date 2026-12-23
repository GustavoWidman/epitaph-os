//! The end of a kernel that cannot go on. What the failing CPU left half
//! done, and the locks it holds, are there for good, so no other CPU may run
//! on: all of them stop before the failure is reported. Then the machine
//! stands still, or resets if `panic=` on the command line or
//! `/proc/sys/kernel/panic` says so, as on Linux.

use core::{
    hint::spin_loop,
    sync::atomic::{AtomicI32, AtomicUsize, Ordering},
    time::Duration,
};

use crate::{
    arch::{Arch, Cpu, CurrentArch},
    cmdline, console, display, log, percpu, power, smp, time, trial,
};

/// Seconds until the machine resets: never if 0, at once if below.
pub static RESET_AFTER: AtomicI32 = AtomicI32::new(0);

/// The CPU that failed first, plus one.
static FAILED: AtomicUsize = AtomicUsize::new(0);
/// How many CPUs stopped for it.
static STOPPED: AtomicUsize = AtomicUsize::new(0);

/// How long the others have to stop. One that runs with interrupts masked
/// sees the request when it is done, or spins for a lock.
const PATIENCE: Duration = Duration::from_millis(100);

/// How often [`wait`] spins for a second without a clock. How long that takes
/// differs a lot between CPUs.
const SPINS: u32 = 4_000_000;

/// Takes `panic=` from the command line. Without it a boot on trial resets
/// after a few seconds, as a machine that stands still never goes back. This
/// comes before anything that can fail.
pub(crate) fn init() {
    let on_trial = trial::init();
    let seconds = cmdline::value("panic").and_then(|text| text.parse().ok());
    if let Some(seconds) = seconds.or(on_trial.then_some(5)) {
        RESET_AFTER.store(seconds, Ordering::Relaxed);
    }
}

/// Stops every other CPU where it is. Does not return on a CPU that fails
/// after another one did.
pub(crate) fn stop_others() {
    CurrentArch::cpu().disable_interrupts();
    if !percpu::ready() {
        return;
    }
    let me = percpu::this().id;
    match FAILED.compare_exchange(0, me + 1, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => log::show_all(),
        // A failure in the report of another.
        Err(failed) if failed == me + 1 => return,
        Err(_) => stop(),
    }
    let others = percpu::CpuSet(percpu::online().0 & !(1 << me));
    let count = others.0.count_ones() as usize;
    for cpu in others.iter().filter_map(percpu::get) {
        smp::kick_now(cpu);
    }
    let deadline = time::runs().then(|| time::now() + PATIENCE);
    while STOPPED.load(Ordering::Acquire) < count
        && deadline.is_some_and(|deadline| time::now() < deadline)
    {
        spin_loop();
    }
}

/// Stops the calling CPU for good if another one failed. The handler of the
/// interrupt between CPUs calls it, and every loop that spins with
/// interrupts masked.
#[inline]
pub(crate) fn stop_if_asked() {
    let failed = FAILED.load(Ordering::Relaxed);
    if failed != 0 && failed != percpu::this().id + 1 {
        stop();
    }
}

#[cold]
fn stop() -> ! {
    CurrentArch::cpu().disable_interrupts();
    STOPPED.fetch_add(1, Ordering::Release);
    CurrentArch::cpu().halt()
}

/// What comes after the report of a failure: the machine stands still or
/// resets.
pub(crate) fn end() -> ! {
    console::finish_report();
    display::show_log();
    let seconds = RESET_AFTER.load(Ordering::Relaxed);
    if seconds == 0 {
        CurrentArch::cpu().halt()
    }
    let seconds = u32::try_from(seconds).unwrap_or(0);
    console::print_unlocked(format_args!("Epitaph resets in {seconds} s\n"));
    wait(seconds);
    power::reset()
}

/// Leaves the report on the screen for `seconds`, or for as many turns of a
/// loop if the machine failed before its clock ran.
fn wait(seconds: u32) {
    if !time::runs() {
        for _ in 0..u64::from(seconds) * u64::from(SPINS) {
            spin_loop();
        }
        return;
    }
    let deadline = time::now() + Duration::from_secs(seconds.into());
    while time::now() < deadline {
        spin_loop();
    }
}
