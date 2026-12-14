//! Per-CPU data, reached through GS on x86_64 and TPIDR_EL1 on aarch64.
//!
//! On x86_64 the kernel keeps GS_BASE pointed at this block and
//! KERNEL_GS_BASE holding the user value, so an entry from user space runs
//! `swapgs` first and the exit path runs it last.

use alloc::boxed::Box;
use core::{
    mem::offset_of,
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering},
};

use crate::{
    arch::{Context, CurrentArch},
    sched::{CpuSched, Task},
    sync::IrqSpinLock,
};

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
    pub id: usize,
    /// Set by the timer when the time slice ends; checked at the points
    /// where the kernel may switch tasks.
    pub need_resched: AtomicBool,
    pub(crate) current: AtomicPtr<Task>,
    pub(crate) sched: IrqSpinLock<CpuSched>,
    pub(crate) arch: <CurrentArch as Context>::CpuLocal,
}

pub const PERCPU_USER_STACK_SCRATCH: usize = offset_of!(PerCpu, user_stack_scratch);
pub const PERCPU_KERNEL_STACK_TOP: usize = offset_of!(PerCpu, kernel_stack_top);
const _: () = assert!(offset_of!(PerCpu, this) == 0);
const _: () = assert!(PERCPU_USER_STACK_SCRATCH == 8 && PERCPU_KERNEL_STACK_TOP == 16);

// SAFETY: the owning CPU is the only one that touches the fields without a
// lock or an atomic; others only take `sched` or read atomics.
unsafe impl Sync for PerCpu {}

static CPUS: [AtomicPtr<PerCpu>; MAX_CPUS] = [const { AtomicPtr::new(null_mut()) }; MAX_CPUS];

/// The calling CPU's block.
pub fn this() -> &'static PerCpu {
    unsafe { &*(CurrentArch::percpu_base() as *const PerCpu) }
}

pub fn get(id: usize) -> Option<&'static PerCpu> {
    let cpu = CPUS.get(id)?.load(Ordering::Acquire);
    unsafe { cpu.as_ref() }
}

/// Builds the block for the CPU running this and installs it.
pub fn init_cpu(id: usize) -> &'static PerCpu {
    let cpu: &'static mut PerCpu = Box::leak(Box::new(PerCpu {
        this: null_mut(),
        user_stack_scratch: AtomicUsize::new(0),
        kernel_stack_top: AtomicUsize::new(0),
        id,
        need_resched: AtomicBool::new(false),
        current: AtomicPtr::new(null_mut()),
        sched: IrqSpinLock::new(CpuSched::new()),
        arch: CurrentArch::new_cpu_local(),
    }));
    cpu.this = cpu;
    let cpu: &'static PerCpu = cpu;
    unsafe { CurrentArch::install_cpu_local(&cpu.arch, cpu as *const PerCpu as usize) };
    CPUS[id].store(cpu as *const PerCpu as *mut PerCpu, Ordering::Release);
    cpu
}
