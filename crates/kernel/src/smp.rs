//! Bringing up the other CPUs, and the reschedule IPI between them.
//!
//! The boot CPU starts each CPU the ACPI MADT lists, one at a time: it
//! builds the CPU's per-CPU block and boot stack, has the architecture
//! start it (INIT-SIPI-SIPI on x86_64, PSCI `CPU_ON` on aarch64), and waits
//! until the CPU runs kernel code. The two then compare clocks, and the new
//! CPU sets up its interrupt controller and timer, makes its boot thread
//! its idle task, and goes online.

use core::{
    hint::spin_loop,
    mem,
    sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use crate::{
    acpi::Madt,
    arch::{CurrentArch, Platform},
    kprintln, log,
    mm::stack::{KernelStack, TASK_STACK_PAGES},
    percpu::{self, PerCpu, MAX_CPUS},
    sched, time, trial,
};

/// How long a CPU may take from its start to running kernel code, and from
/// there to going online.
const START_TIMEOUT: Duration = Duration::from_secs(1);
/// Rounds of the clock comparison between the boot CPU and a new one.
const CLOCK_ROUNDS: u64 = 2000;

/// How many CPUs the MADT lists, up to `MAX_CPUS`.
static LISTED: AtomicUsize = AtomicUsize::new(1);

/// The stage the CPU being started has reached.
static STAGE: AtomicUsize = AtomicUsize::new(0);
const STAGE_ENTERED: usize = 1;
const STAGE_CLOCK_DONE: usize = 2;

/// The last clock reading either CPU made during the comparison.
static CLOCK_LAST: AtomicU64 = AtomicU64::new(0);
/// The most the new CPU's clock read behind the boot CPU's, and the
/// other way round, in clock ticks.
static BEHIND: AtomicI64 = AtomicI64::new(0);
static AHEAD: AtomicI64 = AtomicI64::new(0);

/// Sends `cpu` the reschedule IPI, unless it is the calling CPU or idle and
/// on the watch for word from others.
pub fn kick(cpu: &PerCpu) {
    if cpu.id != percpu::this().id && !cpu.idle.tell() {
        CurrentArch::send_kick(cpu.hardware_id);
    }
}

/// The reschedule IPI's handler.
pub(crate) fn on_kick() {
    crate::irq::count::kick();
    sched::on_kick();
}

/// Starts every other CPU the MADT lists and returns once each is online
/// or has failed to start.
pub fn start_secondary_cpus(madt: &Madt) {
    let me = CurrentArch::hardware_id();
    let mut next = 1;
    let mut listed = 1;
    for (index, &hardware_id) in madt.cpus.iter().enumerate() {
        if hardware_id == me || madt.cpus[..index].contains(&hardware_id) {
            continue;
        }
        if listed == MAX_CPUS {
            log!(
                Warning,
                "Epitaph cpu limit reached: {} CPUs listed",
                madt.cpus.len()
            );
            break;
        }
        listed += 1;
        if start(next, hardware_id) {
            next += 1;
        }
    }
    LISTED.store(listed, Ordering::Relaxed);
}

/// How many CPUs the firmware lists, counting the boot CPU, up to
/// `MAX_CPUS`.
pub fn listed_cpus() -> usize {
    LISTED.load(Ordering::Relaxed)
}

/// Starts one CPU as number `id`, and reports whether it came up.
fn start(id: usize, hardware_id: u64) -> bool {
    let fail = |reason: &str| {
        log!(
            Error,
            "Epitaph cpu {id} failed hardware_id={hardware_id:#x}: {reason}"
        );
        false
    };
    let Ok(stack) = KernelStack::new(TASK_STACK_PAGES) else {
        return fail("no memory for its stack");
    };
    let cpu = percpu::create(id, hardware_id);
    STAGE.store(0, Ordering::SeqCst);
    CLOCK_LAST.store(0, Ordering::SeqCst);
    BEHIND.store(0, Ordering::Relaxed);
    AHEAD.store(0, Ordering::Relaxed);
    let top = stack.top();
    // The stack becomes the idle task's, for as long as the machine runs.
    mem::forget(stack);
    if let Err(reason) =
        unsafe { CurrentArch::start_cpu(hardware_id, top, cpu as *const PerCpu as usize) }
    {
        return fail(reason);
    }
    if !wait_for(|| STAGE.load(Ordering::Acquire) == STAGE_ENTERED) {
        return fail("it did not start");
    }
    compare_clocks(false);
    STAGE.store(STAGE_CLOCK_DONE, Ordering::Release);
    if !wait_for(|| percpu::online().contains(id)) {
        return fail("it did not go online");
    }
    true
}

fn wait_for(mut done: impl FnMut() -> bool) -> bool {
    let deadline = time::now() + START_TIMEOUT;
    while !done() {
        if time::now() >= deadline {
            return false;
        }
        spin_loop();
    }
    true
}

/// Where a started CPU's architecture code goes once it runs in the
/// kernel's address space on its own stack, with interrupts masked. `cpu`
/// is its per-CPU block.
pub(crate) extern "C" fn secondary_main(cpu: usize) -> ! {
    let cpu: &'static PerCpu = unsafe { &*(cpu as *const PerCpu) };
    percpu::install(cpu);
    STAGE.store(STAGE_ENTERED, Ordering::Release);
    compare_clocks(true);
    while STAGE.load(Ordering::Acquire) != STAGE_CLOCK_DONE {
        spin_loop();
    }
    CurrentArch::init_secondary_platform();
    sched::init_cpu();
    trial::watch();
    let behind = BEHIND.load(Ordering::Relaxed);
    let ahead = AHEAD.load(Ordering::Relaxed);
    let skew = time::ticks_to_nanos(behind.max(ahead).unsigned_abs());
    percpu::set_online(cpu);
    kprintln!(
        "Epitaph cpu {} up hardware_id={:#x} clock_skew_ns={skew}",
        cpu.id,
        cpu.hardware_id,
    );
    sched::idle()
}

/// Both CPUs read their clocks in turn, each after seeing the other's last
/// reading, and record how far a reading fell behind one made before it
/// on the other CPU. Clocks in step never go back.
fn compare_clocks(new_cpu: bool) {
    let worst = if new_cpu { &BEHIND } else { &AHEAD };
    for _ in 0..CLOCK_ROUNDS {
        let before = CLOCK_LAST.load(Ordering::SeqCst);
        let now = CurrentArch::clock_ticks();
        if now < before {
            worst.fetch_max((before - now) as i64, Ordering::Relaxed);
        }
        let _ = CLOCK_LAST.compare_exchange(before, now, Ordering::SeqCst, Ordering::Relaxed);
    }
}
