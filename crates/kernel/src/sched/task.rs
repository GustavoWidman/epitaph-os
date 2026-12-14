use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
};

use crate::{
    arch::{Context, CurrentArch, TrapFrame},
    mm::stack::KernelStack,
    process::Thread,
    sync::IrqSpinLock,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(u64);

impl TaskId {
    fn allocate() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Where a task is. Changes to and from `Runnable` happen under the home
/// CPU's scheduler lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    /// Current on its CPU and in no run queue.
    Running,
    /// In its CPU's run queue.
    Runnable,
    /// Waiting for `wake`. A task sets this on itself before it switches
    /// away, so a blocked task may still be current for a moment.
    Blocked,
    /// Exited. The stack is freed once the CPU has switched off it.
    Dead,
}

/// One schedulable thread: a kernel thread, or the kernel side of a user
/// thread. The top of every kernel stack is kept for the `TrapFrame` an
/// entry from user space saves there.
pub struct Task {
    id: TaskId,
    name: &'static str,
    cpu: usize,
    state: AtomicU8,
    /// The stack pointer `switch` saved; meaningful only while switched out.
    saved_sp: UnsafeCell<usize>,
    kernel_stack_top: usize,
    kernel_stack: IrqSpinLock<Option<KernelStack>>,
    /// Set when something the task watches for readiness announced a
    /// change; see `poll::block`.
    woken: AtomicBool,
    user: Option<Thread>,
}

// SAFETY: `saved_sp` is written only by the home CPU while it switches away
// from the task and read only by it while switching back.
unsafe impl Sync for Task {}

impl Task {
    pub(super) fn new(
        name: &'static str,
        cpu: usize,
        stack: KernelStack,
        entry: extern "C" fn(usize) -> !,
        arg: usize,
        user: Option<Thread>,
    ) -> Self {
        let top = stack.top();
        let below_frame = (top - size_of::<TrapFrame>()) & !15;
        let saved_sp = unsafe { CurrentArch::initial_frame(below_frame, entry, arg) };
        Self {
            id: TaskId::allocate(),
            name,
            cpu,
            state: AtomicU8::new(State::Blocked as u8),
            saved_sp: UnsafeCell::new(saved_sp),
            kernel_stack_top: top,
            kernel_stack: IrqSpinLock::new(Some(stack)),
            woken: AtomicBool::new(false),
            user,
        }
    }

    /// The thread that booted `cpu`, which keeps its boot stack.
    pub(super) fn bootstrap(name: &'static str, cpu: usize) -> Self {
        Self {
            id: TaskId::allocate(),
            name,
            cpu,
            state: AtomicU8::new(State::Running as u8),
            saved_sp: UnsafeCell::new(0),
            kernel_stack_top: 0,
            kernel_stack: IrqSpinLock::new(None),
            woken: AtomicBool::new(false),
            user: None,
        }
    }

    pub fn id(&self) -> TaskId {
        self.id
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The CPU whose run queue the task belongs to.
    pub fn cpu(&self) -> usize {
        self.cpu
    }

    pub fn state(&self) -> State {
        match self.state.load(Ordering::Acquire) {
            0 => State::Running,
            1 => State::Runnable,
            2 => State::Blocked,
            _ => State::Dead,
        }
    }

    pub(super) fn set_state(&self, state: State) {
        self.state.store(state as u8, Ordering::Release);
    }

    pub fn kernel_stack_top(&self) -> usize {
        self.kernel_stack_top
    }

    /// The user side of the task; `None` for a kernel thread.
    pub fn user(&self) -> Option<&Thread> {
        self.user.as_ref()
    }

    /// Where an entry from user space saves the user registers.
    pub fn trap_frame(&self) -> *mut TrapFrame {
        (self.kernel_stack_top - size_of::<TrapFrame>()) as *mut TrapFrame
    }

    pub(super) fn saved_sp(&self) -> *mut usize {
        self.saved_sp.get()
    }

    pub fn set_woken(&self) {
        self.woken.store(true, Ordering::Release);
    }

    pub fn is_woken(&self) -> bool {
        self.woken.load(Ordering::Acquire)
    }

    pub fn take_woken(&self) -> bool {
        self.woken.swap(false, Ordering::AcqRel)
    }

    pub(super) fn release_stack(&self) {
        drop(self.kernel_stack.lock().take());
    }
}
