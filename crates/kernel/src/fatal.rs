//! The end of a kernel that cannot go on. What the failing CPU left half
//! done, and the locks it holds, are there for good, so no other CPU may run
//! on: all of them stop before the failure is reported. Then the machine
//! stands still, or resets if `panic=` on the command line or
//! `/proc/sys/kernel/panic` says so, as on Linux.

use core::{
    hint::spin_loop,
    sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use crate::{
    arch::{kexec, Arch, Cpu, CurrentArch},
    cmdline, console, display, firmware, log, percpu, power, smp, time, trial,
};

/// Seconds until the machine resets: never if 0, at once if below.
pub static RESET_AFTER: AtomicI32 = AtomicI32::new(0);

/// Whether this kernel still takes over what the last one left. Then a machine
/// that stood still would be gone for whoever is not beside it, while an
/// ordinary start finds its disks in order.
static TAKES_OVER: AtomicBool = AtomicBool::new(false);
/// Seconds until the reset where standing still would be for good and
/// `panic=` says nothing.
const UNASKED: i32 = 5;

/// The CPU that failed first, plus one.
static FAILED: AtomicUsize = AtomicUsize::new(0);
/// The CPUs that are on their way to stop for it, a bit each.
static STOPS: AtomicU64 = AtomicU64::new(0);
/// The CPUs that stopped for it, a bit each.
static STOPPED: AtomicU64 = AtomicU64::new(0);
/// Whether nothing failed and the CPUs stop for the next kernel, which wants
/// to start them.
static PARKS: AtomicBool = AtomicBool::new(false);

/// Whether something else is where the notes on frames were.
static NOTES_ARE_GONE: AtomicBool = AtomicBool::new(false);

/// How long the others have to stop. One that runs with interrupts masked
/// sees the request when it is done, or spins for a lock.
const PATIENCE: Duration = Duration::from_millis(100);
/// The same before the next kernel starts. A machine whose host is busy gets
/// the time it needs, as the alternative is to go through the firmware.
const PARK_PATIENCE: Duration = Duration::from_secs(5);

/// How often [`wait`] spins for a second without a clock. How long that takes
/// differs a lot between CPUs.
const SPINS: u32 = 4_000_000;

/// Takes `panic=` from the command line. Without it a boot on trial resets
/// after a few seconds, as a machine that stands still never goes back. This
/// comes before anything that can fail.
pub(crate) fn init() {
    let on_trial = trial::asked().is_some();
    if let Some(seconds) = asked().or(on_trial.then_some(UNASKED)) {
        RESET_AFTER.store(seconds, Ordering::Relaxed);
    }
}

/// What `panic=` says.
fn asked() -> Option<i32> {
    cmdline::value("panic")?.parse().ok()
}

/// From here until [`has_taken_over`] a failure resets the machine unless
/// `panic=0` has it stand still.
pub(crate) fn takes_over() {
    TAKES_OVER.store(true, Ordering::Relaxed);
}

/// What the last kernel left goes on, and `/proc/sys/kernel/panic` holds.
pub(crate) fn has_taken_over() {
    TAKES_OVER.store(false, Ordering::Relaxed);
}

fn reset_after() -> i32 {
    match TAKES_OVER.load(Ordering::Relaxed) {
        true => asked().unwrap_or(UNASKED),
        false => RESET_AFTER.load(Ordering::Relaxed),
    }
}

/// Stops every other CPU where it is. Does not return on a CPU that fails
/// after another one did.
pub(crate) fn stop_others() {
    stop_within(PATIENCE);
}

/// Stops every other CPU in the state that the next kernel starts it from.
/// Fails with one that does not stop.
pub(crate) fn park_others() -> Result<(), usize> {
    PARKS.store(true, Ordering::Release);
    let others = stop_within(PARK_PATIENCE);
    let missing = others.0 & !STOPPED.load(Ordering::Acquire);
    if missing != 0 {
        return Err(missing.trailing_zeros() as usize);
    }
    let deadline = time::now() + PARK_PATIENCE;
    for cpu in others.iter().filter_map(percpu::get) {
        while !kexec::is_parked(cpu.hardware_id) {
            if time::now() >= deadline {
                return Err(cpu.id);
            }
            spin_loop();
        }
    }
    Ok(())
}

/// Has a failure from here on do no more than say what it is and reset the
/// machine: the notes on frames are about to go.
pub(crate) fn give_up_notes() {
    NOTES_ARE_GONE.store(true, Ordering::Release);
}

pub(crate) fn has_notes() -> bool {
    !NOTES_ARE_GONE.load(Ordering::Acquire)
}

/// Asks every other CPU to stop, waits up to `patience` until they have, and
/// says which ones it asked.
fn stop_within(patience: Duration) -> percpu::CpuSet {
    CurrentArch::cpu().disable_interrupts();
    if !percpu::ready() {
        return percpu::CpuSet(0);
    }
    let me = percpu::this().id;
    match FAILED.compare_exchange(0, me + 1, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) if PARKS.load(Ordering::Acquire) => {}
        Ok(_) => {
            trial::hardware::fail(reset_after());
            log::show_all();
        }
        // A failure in the report of another.
        Err(failed) if failed == me + 1 => return percpu::CpuSet(0),
        Err(_) => stop(),
    }
    let others = percpu::CpuSet(percpu::online().0 & !(1 << me));
    for cpu in others.iter().filter_map(percpu::get) {
        smp::kick_now(cpu);
    }
    let deadline = time::runs().then(|| time::now() + patience);
    while STOPPED.load(Ordering::Acquire) & others.0 != others.0
        && deadline.is_some_and(|deadline| time::now() < deadline)
    {
        spin_loop();
    }
    others
}

/// Stops the calling CPU for good if another one failed. The handler of the
/// interrupt between CPUs calls it, and every loop that spins with
/// interrupts masked. In such a loop on its way to stop, the CPU goes on: to
/// start over there would take more of its stack each time around.
#[inline]
pub(crate) fn stop_if_asked() {
    let failed = FAILED.load(Ordering::Relaxed);
    let me = percpu::this().id;
    if failed != 0 && failed != me + 1 && STOPS.load(Ordering::Relaxed) & 1 << me == 0 {
        stop();
    }
}

#[cold]
fn stop() -> ! {
    CurrentArch::cpu().disable_interrupts();
    STOPS.fetch_or(1 << percpu::this().id, Ordering::Relaxed);
    let parks = PARKS.load(Ordering::Acquire);
    if parks {
        kexec::quiet_cpu();
    }
    STOPPED.fetch_or(1 << percpu::this().id, Ordering::Release);
    match parks {
        true => kexec::park(),
        false => CurrentArch::cpu().halt(),
    }
}

/// What comes after the report of a failure: the firmware gets the last lines
/// for the next kernel, and then the machine stands still or resets. With its
/// devices stopped for a hot restart it resets at once.
pub(crate) fn end() -> ! {
    if !has_notes() {
        power::reset()
    }
    console::finish_report();
    display::show_log();
    firmware::crash::keep();
    let seconds = reset_after();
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
