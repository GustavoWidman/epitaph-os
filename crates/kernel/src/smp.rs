//! Bringing up the other CPUs, and the reschedule IPI between them.
//!
//! The boot CPU starts each CPU the ACPI MADT lists, one at a time: it
//! builds the CPU's per-CPU block and boot stack, has the architecture
//! start it (INIT-SIPI-SIPI on x86_64, PSCI `CPU_ON` on aarch64), and waits
//! until the CPU runs kernel code. The two then compare clocks, and the new
//! CPU sets up its interrupt controller and timer, makes its boot thread
//! its idle task, and goes online.
//!
//! A CPU that takes too long is given up. It may still come later, when the
//! next one is on its way: then it finds that nobody waits for it and stops.
//! Its stack and its block are never used again.

use core::{
    hint::spin_loop,
    marker::PhantomData,
    mem,
    sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use crate::{
    acpi::Madt,
    arch::{Arch, Cpu, CpuStart, CurrentArch, Platform},
    kprintln, log,
    mm::{
        frame::Purpose,
        stack::{KernelStack, TASK_STACK_PAGES},
    },
    percpu::{self, PerCpu, MAX_CPUS},
    sched,
    sync::relax,
    time, trial,
};

/// How long a CPU may take from its start to running kernel code, and from
/// there to going online.
const START_TIMEOUT: Duration = Duration::from_secs(1);
/// Rounds of the clock comparison between the boot CPU and a new one.
const CLOCK_ROUNDS: u64 = 2000;

/// How many CPUs the MADT lists, up to `MAX_CPUS`.
static LISTED: AtomicUsize = AtomicUsize::new(1);

/// The address of the block of the CPU that the boot CPU waits for, or 0.
/// Whoever of the two sets it to 0 decides whether that CPU is in or given up.
static AWAITED: AtomicUsize = AtomicUsize::new(0);
/// The boot CPU is through with the clocks of the CPU being started.
static CLOCK_DONE: AtomicBool = AtomicBool::new(false);

/// The last clock reading either CPU made during the comparison.
static CLOCK_LAST: AtomicU64 = AtomicU64::new(0);
/// The most the new CPU's clock read behind the boot CPU's, and the
/// other way round, in clock ticks.
static BEHIND: AtomicI64 = AtomicI64::new(0);
static AHEAD: AtomicI64 = AtomicI64::new(0);

/// The IPIs that a CPU puts off. Only the CPU itself touches them.
pub(crate) struct Kicks {
    /// How many [`HeldKicks`] and [`GatheredKicks`] there are, one inside
    /// another.
    held: AtomicU32,
    /// A bit for each CPU that is to get one.
    waiting: AtomicU64,
}

impl Kicks {
    pub(crate) const fn new() -> Kicks {
        Kicks {
            held: AtomicU32::new(0),
            waiting: AtomicU64::new(0),
        }
    }
}

/// While one lives, the calling CPU puts off the IPIs of [`kick`], and sends
/// them once the last is dropped. Who wakes tasks with a lock held makes one
/// before it takes the lock, so that it lets go of the lock first.
///
/// Interrupts are masked from the first to the last of them, so no IPI waits
/// when the CPU takes an interrupt, switches tasks, halts or returns to a
/// program.
///
/// To send an IPI makes a virtual CPU leave the guest, and a busy host may run
/// something else before it comes back. Whoever wants a lock that it holds
/// waits for as long, the task that it woke above all.
///
/// No wakeup is lost in between. The task is in the queue of its CPU before
/// [`kick`] is called, and stays there. If that CPU
/// - watches for word, `kick` tells it at once.
/// - halts, the IPI comes late, but it comes, as the calling CPU does nothing
///   else before it sends it.
/// - comes to be idle only now, it takes the lock of its queue before it
///   halts. The task was put there under that lock, so it finds it.
///
/// With one CPU up there is none to send an IPI to. Then it does nothing, and
/// interrupts stay as they are.
#[must_use]
pub struct HeldKicks {
    /// It counts in [`Kicks::held`].
    holds: bool,
    interrupts_enabled: bool,
    /// It belongs to the CPU it was made on.
    _of_this_cpu: PhantomData<*const ()>,
}

#[inline]
pub fn hold_kicks() -> HeldKicks {
    if !percpu::has_several() {
        return HeldKicks {
            holds: false,
            interrupts_enabled: false,
            _of_this_cpu: PhantomData,
        };
    }
    let interrupts_enabled = CurrentArch::cpu().disable_interrupts();
    let held = &percpu::this().kicks.held;
    held.store(held.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    HeldKicks {
        holds: true,
        interrupts_enabled,
        _of_this_cpu: PhantomData,
    }
}

impl Drop for HeldKicks {
    #[inline]
    fn drop(&mut self) {
        if !self.holds {
            return;
        }
        let held = &percpu::this().kicks.held;
        let others = held.load(Ordering::Relaxed) - 1;
        held.store(others, Ordering::Relaxed);
        if others == 0 {
            send_waiting_kicks();
        }
        CurrentArch::cpu().restore_interrupts(self.interrupts_enabled);
    }
}

/// While one lives, the calling CPU puts off the IPIs of [`kick`] as it does
/// for [`HeldKicks`], but goes on to take interrupts. The IPIs go out once it is
/// dropped, and before that at the end of each interrupt, so that what an
/// interrupt wakes does not wait for whom it interrupted.
///
/// Who has many things in a row for programs on other CPUs makes one, and is
/// done with them soon. If each thing sent its own IPI, a program that is
/// quicker than an IPI would take each alone, and sleep and be woken for every
/// one of them. The caller does not sleep meanwhile.
#[must_use]
pub struct GatheredKicks {
    /// It counts in [`Kicks::held`].
    holds: bool,
    /// It belongs to the CPU it was made on.
    _of_this_cpu: PhantomData<*const ()>,
}

pub fn gather_kicks() -> GatheredKicks {
    let holds = percpu::has_several();
    if holds {
        percpu::this().kicks.held.fetch_add(1, Ordering::Relaxed);
    }
    GatheredKicks {
        holds,
        _of_this_cpu: PhantomData,
    }
}

impl Drop for GatheredKicks {
    fn drop(&mut self) {
        if self.holds && percpu::this().kicks.held.fetch_sub(1, Ordering::Relaxed) == 1 {
            let enabled = CurrentArch::cpu().disable_interrupts();
            send_waiting_kicks();
            CurrentArch::cpu().restore_interrupts(enabled);
        }
    }
}

/// Sends the IPIs that the calling CPU has put off, with interrupts masked.
#[inline]
pub(crate) fn send_waiting_kicks() {
    let waiting = &percpu::this().kicks.waiting;
    let cpus = waiting.load(Ordering::Relaxed);
    if cpus != 0 {
        waiting.store(0, Ordering::Relaxed);
        send_kicks(cpus);
    }
}

/// Whether the calling CPU has put off an IPI.
#[cfg(feature = "ktest")]
pub(crate) fn has_waiting_kicks() -> bool {
    percpu::this().kicks.waiting.load(Ordering::Relaxed) != 0
}

/// Fails if the CPU still puts IPIs off, where its task gives the CPU up.
#[inline]
pub(crate) fn check_kicks() {
    #[cfg(debug_assertions)]
    {
        let held = percpu::this().kicks.held.load(Ordering::Relaxed);
        assert_eq!(held, 0, "a task may wait while it holds IPIs back");
    }
}

/// Sends the reschedule IPI to the CPUs whose bits are set.
fn send_kicks(mut cpus: u64) {
    while cpus != 0 {
        let cpu = percpu::get(cpus.trailing_zeros() as usize);
        CurrentArch::send_kick(cpu.expect("a CPU to kick is up").hardware_id);
        cpus &= cpus - 1;
    }
}

/// Sends `cpu` the reschedule IPI, unless it is the calling CPU or idle and
/// on the watch for word from others. With [`HeldKicks`] it goes out later.
pub fn kick(cpu: &PerCpu) {
    let me = percpu::this();
    if cpu.id == me.id || cpu.idle.tell() {
        return;
    }
    let Kicks { held, waiting } = &me.kicks;
    if held.load(Ordering::Relaxed) == 0 {
        CurrentArch::send_kick(cpu.hardware_id);
    } else {
        // With [`GatheredKicks`] an interrupt may come in between.
        waiting.fetch_or(1 << cpu.id, Ordering::Relaxed);
    }
}

/// [`kick`] for a caller that waits until `cpu` has answered, for which the
/// IPI has to go out at once.
pub fn kick_now(cpu: &PerCpu) {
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

/// Starts one CPU as number `id`, and reports whether that is taken: it is by
/// a CPU that came into the kernel, even if it is not online yet.
fn start(id: usize, hardware_id: u64) -> bool {
    let fail = |reason: &str| {
        log!(
            Error,
            "Epitaph cpu {id} failed hardware_id={hardware_id:#x}: {reason}"
        );
        false
    };
    let Ok(stack) = KernelStack::new(TASK_STACK_PAGES, Purpose::Kernel) else {
        return fail("no memory for its stack");
    };
    let cpu = percpu::create(id, hardware_id);
    let block = cpu as *const PerCpu as usize;
    CLOCK_DONE.store(false, Ordering::SeqCst);
    AWAITED.store(block, Ordering::SeqCst);
    CLOCK_LAST.store(0, Ordering::SeqCst);
    BEHIND.store(0, Ordering::Relaxed);
    AHEAD.store(0, Ordering::Relaxed);
    let top = stack.top();
    // The stack becomes the idle task's, for as long as the machine runs.
    mem::forget(stack);
    // SAFETY: the stack is new and never freed, and the CPU is started once.
    let start = unsafe { CurrentArch::prepare_cpu(hardware_id, top, block) };
    if let Err(reason) = start.and_then(send) {
        AWAITED.store(0, Ordering::Relaxed);
        return fail(reason);
    }
    if !wait_for(|| AWAITED.load(Ordering::Acquire) == 0) && no_longer_awaited(block) {
        return fail("it did not start");
    }
    compare_clocks(false);
    CLOCK_DONE.store(true, Ordering::Release);
    if !wait_for(|| percpu::online().contains(id)) {
        fail("it did not go online");
    }
    true
}

/// Ends the wait for the CPU of `block`, and reports whether it still was on.
fn no_longer_awaited(block: usize) -> bool {
    AWAITED
        .compare_exchange(block, 0, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
}

fn send(start: CpuStart) -> Result<(), &'static str> {
    #[cfg(feature = "ktest")]
    if late::puts_off(start) {
        return Ok(());
    }
    CurrentArch::start_cpu(start)
}

/// With `late_cpu` on the command line, the first CPU to be started gets to
/// know of it only when the start of the next one is prepared.
#[cfg(feature = "ktest")]
pub mod late {
    use super::*;
    use crate::cmdline;

    static STEP: AtomicUsize = AtomicUsize::new(0);
    static START: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    /// How long the late one has before the next.
    const AHEAD: Duration = Duration::from_millis(20);

    /// Whether a CPU was started late.
    pub fn is_there() -> bool {
        STEP.load(Ordering::Relaxed) == 2
    }

    pub(super) fn puts_off(start: CpuStart) -> bool {
        if !cmdline::options().any(|option| option == "late_cpu") {
            return false;
        }
        match STEP.load(Ordering::Relaxed) {
            0 => {
                let fields = [start.hardware_id, start.code, start.parameters];
                for (to, field) in START.iter().zip(fields) {
                    to.store(field, Ordering::Relaxed);
                }
                STEP.store(1, Ordering::Relaxed);
                true
            }
            1 => {
                let [hardware_id, code, parameters] =
                    START.each_ref().map(|field| field.load(Ordering::Relaxed));
                let is_sent = CurrentArch::start_cpu(CpuStart {
                    hardware_id,
                    code,
                    parameters,
                });
                is_sent.expect("the late CPU cannot be started");
                let deadline = time::now() + AHEAD;
                while time::now() < deadline {
                    spin_loop();
                }
                STEP.store(2, Ordering::Relaxed);
                false
            }
            _ => false,
        }
    }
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
    if !no_longer_awaited(cpu) {
        // Another CPU may have the number by now.
        CurrentArch::cpu().halt()
    }
    // SAFETY: `start` passes the address of a block that it leaks.
    let cpu: &'static PerCpu = unsafe { &*(cpu as *const PerCpu) };
    percpu::install(cpu);
    compare_clocks(true);
    while !CLOCK_DONE.load(Ordering::Acquire) {
        relax();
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
