//! What a CPU does that has nothing to run.
//!
//! To halt and to be woken by an interrupt takes microseconds, and tens of
//! them in a virtual machine, where both leave it. So a CPU that was idle
//! only for moments before watches for word from others for a while, and one
//! that has something for it then sends no interrupt.
//!
//! That takes time of the host's CPU, which a host with more to run than CPUs
//! gives to others and takes from what the machine does itself. If the host says
//! how much it takes, a gate opens while that is a lot, else it is always open.
//! Behind it are two rules. A CPU that watches and stands still for a while has
//! all of them halt at once for a spell. And no CPU watches while its own timer
//! comes first, which nobody has to send.
//!
//! While the gate is closed, a CPU watches in spite of a timer, as most programs
//! that wait for others have set one as well. But each time that the timer comes
//! first it watches for less long, so that one that only naps soon halts at once.

use core::{
    hint::spin_loop,
    sync::atomic::{AtomicU32, AtomicU8, Ordering},
    time::Duration,
};

use ::sched::{Account, Gate, Spell};

use super::{on_kick, policy, pressure, probe, schedule, steal, stolen_time, IDLE};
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

/// Open while the host takes much of what the CPUs want.
static GATE: Gate = Gate::new();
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
    /// What the host took of the CPU.
    account: Account,
}

impl Idle {
    pub(crate) const fn new() -> Idle {
        Idle {
            state: AtomicU8::new(AWAY),
            patience: AtomicU32::new(0),
            account: Account::new(),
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

    /// Takes note of what the host took of this CPU, the calling one, which ran
    /// until `now`. Now and then it looks at what it took of all.
    fn ran(&self, now: Instant) {
        if !stolen_time::is_told() {
            return;
        }
        let counter = stolen_time::total(percpu::this().id);
        self.account.ran(now.as_nanos(), counter);
        if self.account.is_due() {
            let all = percpu::all().map(|cpu| &cpu.idle.account);
            self.account.look(all, &GATE, now.as_nanos());
        }
    }

    /// Watches for a while, with interrupts enabled in between. With the gate
    /// open it does not if `timer` comes by then, and with the gate closed it
    /// learns from one that does. Reports whether there is something to do.
    fn watch(&self, timer: Instant) -> bool {
        let patience = self.patience();
        if patience.is_zero() {
            return false;
        }
        let mut now = time::now();
        let end = now + patience;
        self.ran(now);
        let is_open = is_gate_open(now);
        if is_open && (timer <= end || HOST_IS_BUSY.is_on(now.as_nanos())) {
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
            if is_open && now.saturating_duration_since(before) >= STOOD_STILL {
                HOST_IS_BUSY.begin(now.as_nanos());
            }
        }
        let heard = self.state.swap(AWAY, Ordering::AcqRel) & TOLD != 0;
        if heard && !is_open && now >= timer {
            self.learn(false);
        }
        heard
    }

    /// Halts until an interrupt comes, and learns from how long that took:
    /// a CPU that would have seen the end of it watches longer, and another
    /// one less. One that `timer` ended says nothing about the others, but with
    /// the gate closed it was in vain to watch before.
    fn halt(&self, timer: Instant) {
        let began = time::now();
        self.ran(began);
        CurrentArch::cpu().wait_for_interrupt();
        let now = time::now();
        if stolen_time::is_told() {
            let counter = stolen_time::total(percpu::this().id);
            self.account.halted(now.as_nanos(), counter);
        }
        if now < timer {
            let halted = now.saturating_duration_since(began);
            self.learn(self.patience() + halted <= MOST);
        } else if !is_gate_open(now) {
            self.learn(false);
        }
    }

    /// Has the CPU watch twice as long next time if that `pays`, else half as
    /// long and in the end not at all.
    fn learn(&self, pays: bool) {
        let patience = self.patience();
        let next = if pays {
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

/// Whether the rules for a busy host hold, for want of a host that says how busy
/// it is as well.
#[inline]
fn is_gate_open(now: Instant) -> bool {
    !stolen_time::is_told() || GATE.is_open(now.as_nanos())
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
        probe::at(probe::LOOKS);
        if find_work(cpu) {
            probe::at(probe::RUNS);
            schedule();
            continue;
        }
        unclaim(cpu);
        let timer = cpu.sched.lock().armed;
        probe::at(probe::WATCHES);
        if cpu.idle.watch(timer) {
            on_kick();
            continue;
        }
        // A CPU that queued a task and did not find this one on the list yet
        // tells nobody of it.
        probe::pass_all();
        probe::at(probe::LOOKS);
        if find_work(cpu) {
            probe::at(probe::RUNS);
            schedule();
        } else {
            // Only now, as a short wait for work is no reason to load a root
            // twice. An interrupt that came since is taken by the halt.
            tlb::rest();
            let timer = cpu.sched.lock().armed;
            probe::at(probe::HALTS);
            cpu.idle.halt(timer);
            #[cfg(feature = "ktest")]
            if time::now() < timer && !cpu.sched.lock().waits() {
                EMPTY_HALTS[cpu.id].fetch_add(1, Ordering::Relaxed);
            }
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

/// Whether the gate is open, if the host says how much it takes.
#[cfg(feature = "ktest")]
pub(crate) fn gate() -> Option<bool> {
    stolen_time::is_told().then(|| GATE.is_open(time::now().as_nanos()))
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

/// How many halts of each CPU ended before its timer came and left it nothing to
/// do. A machine may end one for no reason.
#[cfg(feature = "ktest")]
pub(crate) static EMPTY_HALTS: [AtomicU32; percpu::MAX_CPUS] =
    [const { AtomicU32::new(0) }; percpu::MAX_CPUS];

/// Makes a thread that runs `body` on `cpus`, and returns what queues it on the
/// calling CPU and tells nobody.
#[cfg(feature = "ktest")]
pub(crate) fn quiet(
    cpus: crate::percpu::CpuSet,
    body: impl FnOnce() + Send + 'static,
) -> Result<impl FnOnce(), crate::mm::paging::MapError> {
    use super::{new_kernel_task, report, KernelStack, Purpose, TASK_STACK_PAGES};

    let stack = KernelStack::new(TASK_STACK_PAGES, Purpose::Kernel)?;
    let task = new_kernel_task("quiet", stack, cpus, body);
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
    use super::{new_kernel_task, report, KernelStack, Purpose, TASK_STACK_PAGES, TICK};
    use crate::{percpu::CpuSet, smp};

    let cpus = CpuSet((1 << percpu::this().id) | (1 << other));
    let stack = KernelStack::new(TASK_STACK_PAGES, Purpose::Kernel)?;
    let task = new_kernel_task("unheard", stack, cpus, body);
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
