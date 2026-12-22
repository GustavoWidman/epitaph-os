//! What a CPU does that has nothing to run.
//!
//! To halt and to be woken by an interrupt takes microseconds, and tens of
//! them in a virtual machine, where both leave it. So a CPU that was idle
//! only for moments before watches for word from others for a while, and one
//! that has something for it then sends no interrupt.

use core::{
    hint::spin_loop,
    sync::atomic::{AtomicU32, AtomicU8, Ordering},
    time::Duration,
};

use super::{on_kick, policy, pressure, schedule, steal, IDLE};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    mm::tlb,
    percpu::{self, PerCpu},
    time,
};

/// The longest that a CPU watches before it halts.
const MOST: Duration = Duration::from_micros(200);
/// How long it watches after the first halt that was shorter than [`MOST`].
const FIRST: Duration = Duration::from_micros(50);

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
    pub(super) fn watches(&self) -> bool {
        self.state.load(Ordering::Relaxed) & WATCHES != 0
    }

    fn patience(&self) -> Duration {
        Duration::from_nanos(self.patience.load(Ordering::Relaxed).into())
    }

    /// Watches for a while, with interrupts enabled in between. Reports
    /// whether there is something to do.
    fn watch(&self) -> bool {
        let patience = self.patience();
        if patience.is_zero() {
            return false;
        }
        let end = time::now() + patience;
        self.state.store(WATCHES, Ordering::Release);
        CurrentArch::cpu().enable_interrupts();
        while self.state.load(Ordering::Relaxed) & TOLD == 0 && time::now() < end {
            spin_loop();
        }
        CurrentArch::cpu().disable_interrupts();
        self.state.swap(AWAY, Ordering::AcqRel) & TOLD != 0
    }

    /// Halts until an interrupt comes, and learns from how long that took:
    /// a CPU that would have seen the end of it watches longer, and another
    /// one less.
    fn halt(&self) {
        let began = time::now();
        CurrentArch::cpu().wait_for_interrupt();
        let halted = time::now().saturating_duration_since(began);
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
        if cpu.idle.watch() {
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
            cpu.idle.halt();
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
    use super::{exit, new_task, report, Next, State, TASK_STACK_PAGES, TICK};
    use crate::{percpu::CpuSet, smp};

    let cpus = CpuSet((1 << percpu::this().id) | (1 << other));
    let body = move || {
        body();
        exit as Next
    };
    let task = new_task("unheard", None, cpus, TASK_STACK_PAGES, body)?;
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
        let now = time::now();
        task.set_cpu(cpu.id);
        task.set_state(State::Runnable);
        task.queued.wait(now);
        pressure::queued(cpu.id, &task, now);
        sched.add(task);
        sched.show(cpu);
    })
}
