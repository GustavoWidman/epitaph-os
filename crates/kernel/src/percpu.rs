//! Per-CPU data, reached through GS on x86_64 and TPIDR_EL1 on aarch64.
//!
//! On x86_64 the kernel keeps GS_BASE pointed at this block and
//! KERNEL_GS_BASE holding the user value, so an entry from user space runs
//! `swapgs` first and the exit path runs it last.

use alloc::boxed::Box;
use core::{
    mem::offset_of,
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering},
};

use ::cgroup::memory::Stock;
use ::random::Generator;
use ::sched::Held;

use crate::{
    arch::{Context, CurrentArch},
    block,
    cgroup::memory,
    irq,
    mm::{
        self,
        frame::Purpose,
        stack::{KernelStack, INTERRUPT_STACK_PAGES},
        tlb,
    },
    netdev::{backlog::Backlog, doorbell::Doorbells},
    poll::Echoes,
    profile::CpuProfile,
    random,
    sched::{CpuSched, Idle, Task},
    smp::Kicks,
    sync::IrqSpinLock,
};

/// The most CPUs the kernel runs; a CPU set is one `u64`.
pub const MAX_CPUS: usize = 64;

/// One CPU's block. Assembly reaches the first fields at fixed offsets.
#[repr(C)]
pub struct PerCpu {
    this: *const PerCpu,
    /// Where the `syscall` entry parks the user stack pointer before it
    /// loads `kernel_stack_top`.
    pub user_stack_scratch: AtomicUsize,
    /// The top of the running task's kernel stack.
    pub kernel_stack_top: AtomicUsize,
    /// The kernel's number for the CPU, counted from 0 in the order the
    /// CPUs came up.
    pub id: usize,
    /// The interrupt controller's name for the CPU: its local APIC ID on
    /// x86_64, its MPIDR affinity on aarch64.
    pub hardware_id: u64,
    /// Where the trace of the running task goes.
    #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
    pub(crate) traced: AtomicPtr<crate::kcov::Area>,
    /// Set by the timer when the time slice ends; checked at the points
    /// where the kernel may switch tasks.
    pub need_resched: AtomicBool,
    /// Set when a limit of the running task's groups leaves it no time on this
    /// CPU. It stops where it holds nothing that others wait for.
    pub(crate) starved: AtomicBool,
    /// An interrupt that comes now ended a guest, whose time counts as that of
    /// a program.
    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    pub(crate) has_run_guest: AtomicBool,
    /// How many [`crate::sync::SpinLock`]s the CPU has.
    #[cfg(debug_assertions)]
    pub(crate) spinlocks: AtomicU32,
    /// The `Rank` of the running task. It changes under `sched`.
    pub(crate) rank: AtomicU8,
    pub(crate) current: AtomicPtr<Task>,
    pub(crate) sched: IrqSpinLock<CpuSched>,
    /// How many ordinary tasks wait in the queue of `sched`, for other CPUs
    /// that look for work. It changes under that lock.
    pub(crate) waiting: AtomicU32,
    /// The CPUs that one of those may run on, while there are any. It may have
    /// others, but lacks none.
    pub(crate) reach: AtomicU64,
    pub(crate) idle: Idle,
    pub(crate) kicks: Kicks,
    /// TLB shootdown requests from other CPUs, and the user root this CPU
    /// translates through.
    pub(crate) tlb: tlb::CpuTlb,
    /// Whose branches the CPU guesses, as `errata::branches::Owner` packs it.
    pub(crate) branches: AtomicU64,
    /// The thread whose registers the CPU has: those that only programs use.
    pub(crate) registers: Held,
    /// How often the CPU came by `trial::look`.
    pub(crate) looks: AtomicU32,
    /// Frames and small heap objects this CPU keeps for itself; touched
    /// only by this CPU with interrupts masked.
    pub(crate) caches: mm::CpuCaches,
    /// Pages charged ahead to a control group.
    pub(crate) stock: Stock,
    /// The pages in use that this CPU had, less those it gave back.
    pub(crate) pages: memory::Pages,
    /// The same of the pages of the kernel's own memory.
    pub(crate) tally: mm::tally::Tally,
    /// The pages that programs asked for on this CPU, less those they gave up.
    pub(crate) asked: mm::promise::Asked,
    /// What this CPU sent to disks.
    pub(crate) paged: block::Paged,
    pub(crate) profile: CpuProfile,
    pub(crate) echoes: Echoes,
    /// Serves this CPU's requests for random bytes.
    pub(crate) random: IrqSpinLock<Generator>,
    /// When this CPU's interrupts came; touched only by this CPU with
    /// interrupts masked.
    pub(crate) timing: random::Timing,
    /// The time this CPU's interrupts took.
    pub(crate) served: irq::time::Served,
    /// Where the interrupt that it serves found it.
    pub(crate) found: irq::Found,
    /// Frames on their way between interfaces.
    pub(crate) backlog: Backlog,
    pub(crate) doorbells: Doorbells,
    /// What interrupts are served on.
    pub(crate) interrupt_stack: KernelStack,
    pub(crate) arch: <CurrentArch as Context>::CpuLocal,
    /// Until when, in ns since boot, no more reclaims are worth their time. It
    /// is last as it is rarely needed, and the fields before it often.
    pub(crate) next_reclaim: AtomicU64,
}

pub const PERCPU_USER_STACK_SCRATCH: usize = offset_of!(PerCpu, user_stack_scratch);
pub const PERCPU_KERNEL_STACK_TOP: usize = offset_of!(PerCpu, kernel_stack_top);
const _: () = assert!(offset_of!(PerCpu, this) == 0);
const _: () = assert!(PERCPU_USER_STACK_SCRATCH == 8 && PERCPU_KERNEL_STACK_TOP == 16);

// SAFETY: the owning CPU is the only one that touches the fields without a
// lock or an atomic; others only take `sched` or use atomics.
unsafe impl Sync for PerCpu {}

static CPUS: [AtomicPtr<PerCpu>; MAX_CPUS] = [const { AtomicPtr::new(null_mut()) }; MAX_CPUS];
/// The CPUs that have come up, one bit each.
static ONLINE: AtomicU64 = AtomicU64::new(0);

/// The calling CPU's block.
pub fn this() -> &'static PerCpu {
    unsafe { &*(CurrentArch::percpu_base() as *const PerCpu) }
}

/// Whether the calling CPU has installed its block. Only early boot on the
/// first CPU runs without one.
pub fn ready() -> bool {
    ONLINE.load(Ordering::Relaxed) != 0
}

pub fn get(id: usize) -> Option<&'static PerCpu> {
    let cpu = CPUS.get(id)?.load(Ordering::Acquire);
    unsafe { cpu.as_ref() }
}

/// The CPUs that are up.
pub fn online() -> CpuSet {
    CpuSet(ONLINE.load(Ordering::Acquire))
}

/// Whether more than one CPU is up.
#[inline]
pub fn has_several() -> bool {
    let online = ONLINE.load(Ordering::Relaxed);
    online & online.wrapping_sub(1) != 0
}

/// Every block of a CPU that is up.
pub fn all() -> impl Iterator<Item = &'static PerCpu> {
    online().iter().filter_map(get)
}

/// Builds the block of CPU `id`, whose interrupt controller calls it
/// `hardware_id`. The CPU itself installs it with `install`.
pub fn create(id: usize, hardware_id: u64) -> &'static PerCpu {
    assert!(id < MAX_CPUS, "too many CPUs");
    let cpu: &'static mut PerCpu = Box::leak(Box::new(PerCpu {
        this: null_mut(),
        user_stack_scratch: AtomicUsize::new(0),
        kernel_stack_top: AtomicUsize::new(0),
        id,
        hardware_id,
        #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
        traced: AtomicPtr::new(null_mut()),
        need_resched: AtomicBool::new(false),
        starved: AtomicBool::new(false),
        #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
        has_run_guest: AtomicBool::new(false),
        #[cfg(debug_assertions)]
        spinlocks: AtomicU32::new(0),
        rank: AtomicU8::new(0),
        current: AtomicPtr::new(null_mut()),
        sched: IrqSpinLock::new(CpuSched::new(id)),
        waiting: AtomicU32::new(0),
        reach: AtomicU64::new(0),
        idle: Idle::new(),
        kicks: Kicks::new(),
        tlb: tlb::CpuTlb::new(),
        branches: AtomicU64::new(0),
        registers: Held::new(),
        looks: AtomicU32::new(0),
        caches: mm::CpuCaches::new(),
        stock: Stock::new(),
        pages: memory::Pages::new(),
        tally: mm::tally::Tally::new(),
        asked: mm::promise::Asked::new(),
        paged: block::Paged::default(),
        profile: CpuProfile::new(),
        echoes: Echoes::new(),
        random: IrqSpinLock::new(Generator::new()),
        timing: random::Timing::new(),
        served: irq::time::Served::new(),
        found: irq::Found::new(),
        backlog: Backlog::new(),
        doorbells: Doorbells::new(),
        interrupt_stack: KernelStack::new(INTERRUPT_STACK_PAGES, Purpose::Kernel)
            .expect("no memory for an interrupt stack"),
        arch: CurrentArch::new_cpu_local(),
        next_reclaim: AtomicU64::new(0),
    }));
    cpu.this = cpu;
    let cpu: &'static PerCpu = cpu;
    CPUS[id].store(cpu as *const PerCpu as *mut PerCpu, Ordering::Release);
    cpu
}

/// Points the calling CPU's per-CPU register at `cpu` and loads its
/// tables. Runs on that CPU with interrupts masked, before it allocates.
pub fn install(cpu: &'static PerCpu) {
    unsafe { CurrentArch::install_cpu_local(&cpu.arch, cpu as *const PerCpu as usize) };
}

/// Counts the calling CPU as up: it takes tasks, IPIs and shootdowns.
pub fn set_online(cpu: &PerCpu) {
    ONLINE.fetch_or(1 << cpu.id, Ordering::AcqRel);
}

/// A set of CPUs by kernel number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuSet(pub u64);

impl CpuSet {
    pub const ALL: CpuSet = CpuSet(u64::MAX);

    pub const fn contains(self, cpu: usize) -> bool {
        cpu < MAX_CPUS && self.0 & (1 << cpu) != 0
    }

    pub const fn intersect(self, other: CpuSet) -> CpuSet {
        CpuSet(self.0 & other.0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The first CPU of the set from `cpu` on, going around past the last.
    pub const fn first_from(self, cpu: usize) -> Option<usize> {
        let from = self.0.rotate_right(cpu as u32);
        match from.trailing_zeros() as usize {
            MAX_CPUS => None,
            steps => Some((cpu + steps) % MAX_CPUS),
        }
    }

    pub const fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    pub fn iter(self) -> impl Iterator<Item = usize> {
        (0..MAX_CPUS).filter(move |&cpu| self.contains(cpu))
    }
}
