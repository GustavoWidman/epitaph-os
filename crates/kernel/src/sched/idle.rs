//! What a CPU does that has nothing to run.
//!
//! To halt and to be woken by an interrupt takes microseconds, and tens of
//! them in a virtual machine, where both leave it. So a CPU that was idle
//! only for moments before watches for word from others for a while, and one
//! that has something for it then sends no interrupt.
//!
//! That takes time of the host's CPU, which a host with more to run than CPUs
//! gives to others and takes from what the machine does itself. A CPU that
//! watches sees as much: it stands still for a while. Then all of them halt at
//! once for a spell. Nor does a CPU watch while its own timer comes first,
//! which nobody has to send.

use core::{
    hint::spin_loop,
    sync::atomic::{AtomicU32, AtomicU8, Ordering},
    time::Duration,
};

use ::sched::Spell;

use super::{on_kick, policy, pressure, schedule, steal, IDLE};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    mm::tlb,
    percpu::{self, PerCpu},
    time::{self, Instant},
};

/// The longest that a CPU watches before it halts.
const MOST: Duration = Duration::from_micros(200);
/// How long it watches after the first halt that was shorter than [`MOST`].
const FIRST: Duration = Duration::from_micros(50);

/// How often a CPU that watches pauses between two looks at the clock.
const LOOKS_APART: usize = 8;
/// Between two looks at the clock with interrupts masked. A CPU of its own gets
/// there in less than a microsecond.
const STOOD_STILL: Duration = Duration::from_micros(100);

/// When no CPU watches, as the host has other work for its CPUs.
static HOST_IS_BUSY: Spell = Spell::new();

/// The CPU waits for an interrupt, or is not idle.
const AWAY: u8 = 0;
/// The CPU looks at its [`Idle`].
const WATCHES: u8 = 1 << 0;
/// There is something to do for a CPU that watches.
const TOLD: u8 = 1 << 1;

/// Where a CPU without work hears of some.
pub(crate) struct Idle {
    state: AtomicU8,
    /// How long the CPU watches next time, in nanoseconds. Only the CPU
    /// itself touches it.
    patience: AtomicU32,
}

impl Idle {
    pub(crate) const fn new() -> Idle {
        Idle {
            state: AtomicU8::new(AWAY),
            patience: AtomicU32::new(0),
        }
    }

    /// Tells the CPU that there is something to do, if it watches. Reports
    /// whether it does: any other takes an interrupt.
    #[inline]
    pub(crate) fn tell(&self) -> bool {
        self.watches() && self.state.fetch_or(TOLD, Ordering::AcqRel) & WATCHES != 0
    }

    /// Whether the CPU would hear of something to do at once.
    #[inline]
    pub(crate) fn watches(&self) -> bool {
        self.state.load(Ordering::Relaxed) & WATCHES != 0
    }

    fn patience(&self) -> Duration {
        Duration::from_nanos(self.patience.load(Ordering::Relaxed).into())
    }

    /// Watches for a while, with interrupts enabled in between, unless `timer`
    /// comes by then. Reports whether there is something to do.
    fn watch(&self, timer: Instant) -> bool {
        let patience = self.patience();
        if patience.is_zero() {
            return false;
        }
        let mut now = time::now();
        let end = now + patience;
        if timer <= end || HOST_IS_BUSY.is_on(now.as_nanos()) {
            return false;
        }
        self.state.store(WATCHES, Ordering::Release);
        while self.state.load(Ordering::Relaxed) & TOLD == 0 && now < end {
            CurrentArch::cpu().enable_interrupts();
            spin_loop();
            CurrentArch::cpu().disable_interrupts();
            // Most of the time passes here, where no handler can take it.
            let before = time::now();
            for _ in 0..LOOKS_APART {
                spin_loop();
            }
            now = time::now();
            if now.saturating_duration_since(before) >= STOOD_STILL {
                HOST_IS_BUSY.begin(now.as_nanos());
            }
        }
        self.state.swap(AWAY, Ordering::AcqRel) & TOLD != 0
    }

    /// Halts until an interrupt comes, and learns from how long that took:
    /// a CPU that would have seen the end of it watches longer, and another
    /// one less. One that `timer` ended says nothing about the others.
    fn halt(&self, timer: Instant) {
        let began = time::now();
        CurrentArch::cpu().wait_for_interrupt();
        let now = time::now();
        if now >= timer {
            return;
        }
        let halted = now.saturating_duration_since(began);
        let patience = self.patience();
        let next = if patience + halted <= MOST {
            (patience * 2).clamp(FIRST, MOST)
        } else if patience > FIRST {
            patience / 2
        } else {
            Duration::ZERO
        };
        self.patience
            .store(next.as_nanos() as u32, Ordering::Relaxed);
    }
}

/// Takes `cpu`, which is idle, off the list of those that look for work, as
/// there is some for it.
pub(super) fn claim(cpu: &PerCpu) {
    let bit = 1 << cpu.id;
    if IDLE.load(Ordering::Relaxed) & bit != 0 {
        IDLE.fetch_and(!bit, Ordering::AcqRel);
    }
}

/// Puts `cpu` back on the list, as another one took what there was.
fn unclaim(cpu: &PerCpu) {
    let bit = 1 << cpu.id;
    if IDLE.load(Ordering::Relaxed) & bit == 0 {
        IDLE.fetch_or(bit, Ordering::AcqRel);
    }
}

/// The idle task's loop: run whatever is runnable here or can be taken
/// from another CPU, else wait until something is.
pub fn idle() -> ! {
    let cpu = percpu::this();
    loop {
        CurrentArch::cpu().disable_interrupts();
        if find_work(cpu) {
            schedule();
            continue;
        }
        unclaim(cpu);
        let timer = cpu.sched.lock().armed;
        if cpu.idle.watch(timer) {
            on_kick();
            continue;
        }
        // A CPU that queued a task and did not find this one on the list yet
        // tells nobody of it.
        percpu::all().for_each(|cpu| cpu.sched.pass());
        if find_work(cpu) {
            schedule();
        } else {
            // Only now, as a short wait for work is no reason to load a root
            // twice. An interrupt that came since is taken by the halt.
            tlb::rest();
            let timer = cpu.sched.lock().armed;
            cpu.idle.halt(timer);
        }
    }
}

/// Whether a task waits on `cpu`, this one, or did on another one and now
/// waits here.
fn find_work(cpu: &PerCpu) -> bool {
    if cpu.sched.lock().waits() || policy::pull(cpu) {
        return true;
    }
    let stolen = steal(cpu);
    let found = stolen.is_some();
    if let Some(task) = stolen {
        let mut sched = cpu.sched.lock();
        pressure::queued(cpu.id, &task, time::now());
        sched.add(task);
    }
    found
}

/// Does what a CPU does that the host took while it watched.
#[cfg(feature = "ktest")]
pub(crate) fn find_host_busy() {
    HOST_IS_BUSY.begin(time::now().as_nanos());
}

/// Whether idle CPUs leave those of the host to others.
#[cfg(feature = "ktest")]
pub(crate) fn is_host_busy() -> bool {
    HOST_IS_BUSY.is_on(time::now().as_nanos())
}

/// How often each CPU woke an idle one to look for work.
#[cfg(feature = "ktest")]
pub(crate) static KICKS: [core::sync::atomic::AtomicU64; percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; percpu::MAX_CPUS];

/// Makes a thread that runs `body` on `cpus`, and returns what queues it on the
/// calling CPU and tells nobody.
#[cfg(feature = "ktest")]
pub(crate) fn quiet(
    cpus: crate::percpu::CpuSet,
    body: impl FnOnce() + Send + 'static,
) -> Result<impl FnOnce(), crate::mm::paging::MapError> {
    use super::{exit, new_task, report, KernelStack, Next, Purpose, TASK_STACK_PAGES};

    let body = move || {
        body();
        exit as Next
    };
    let stack = KernelStack::new(TASK_STACK_PAGES, Purpose::Kernel)?;
    let task = new_task("quiet", stack, None, cpus, body);
    report::remember(&task);
    Ok(move || {
        let cpu = percpu::this();
        add_quietly(cpu, &mut cpu.sched.lock(), task);
    })
}

/// Queues `task`, which is new, on `cpu`, this one, whose state `sched` is.
#[cfg(feature = "ktest")]
fn add_quietly(cpu: &PerCpu, sched: &mut super::CpuSched, task: alloc::sync::Arc<super::Task>) {
    let now = time::now();
    task.set_cpu(cpu.id);
    task.set_state(super::State::Runnable);
    task.queued.wait(now);
    pressure::queued(cpu.id, &task, now);
    sched.add(task);
    sched.show(cpu);
}

/// Makes a thread that runs `body`, and returns what queues it on the calling
/// CPU and tells nobody, while `other`, which is idle, is about to halt. A CPU
/// does so if it looks for idle ones before `other` is on their list, which the
/// processor may let it do ahead of showing the thread, for nanoseconds. Here
/// the time is long enough for `other` to miss the thread each time that it
/// looks too early.
#[cfg(feature = "ktest")]
pub(crate) fn unheard(
    other: usize,
    body: impl FnOnce() + Send + 'static,
) -> Result<impl FnOnce(), crate::mm::paging::MapError> {
    use super::{exit, new_task, report, KernelStack, Next, Purpose, TASK_STACK_PAGES, TICK};
    use crate::{percpu::CpuSet, smp};

    let cpus = CpuSet((1 << percpu::this().id) | (1 << other));
    let body = move || {
        body();
        exit as Next
    };
    let stack = KernelStack::new(TASK_STACK_PAGES, Purpose::Kernel)?;
    let task = new_task("unheard", stack, None, cpus, body);
    report::remember(&task);
    Ok(move || {
        let cpu = percpu::this();
        let mut sched = cpu.sched.lock();
        // One that halted before looks for work again.
        smp::kick(percpu::get(other).expect("the other CPU is up"));
        // Its last tick may wake it once more.
        let queued = time::now() + 3 * TICK;
        while time::now() < queued {
            spin_loop();
        }
        add_quietly(cpu, &mut sched, task);
    })
}
