use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicU64, AtomicU8, Ordering},
};

use crate::{
    arch::{Context, CurrentArch},
    mm::stack::KernelStack,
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

/// One kernel thread. Later parts of a process (address space, files,
/// signals, personality) become fields here, each an `Arc` that `clone`
/// shares or copies.
pub struct Task {
    id: TaskId,
    name: &'static str,
    cpu: usize,
    state: AtomicU8,
    /// The stack pointer `switch` saved; meaningful only while switched out.
    saved_sp: UnsafeCell<usize>,
    kernel_stack_top: usize,
    kernel_stack: IrqSpinLock<Option<KernelStack>>,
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
    ) -> Self {
        let top = stack.top();
        let saved_sp = unsafe { CurrentArch::initial_frame(top, entry, arg) };
        Self {
            id: TaskId::allocate(),
            name,
            cpu,
            state: AtomicU8::new(State::Blocked as u8),
            saved_sp: UnsafeCell::new(saved_sp),
            kernel_stack_top: top,
            kernel_stack: IrqSpinLock::new(Some(stack)),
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

    pub(super) fn saved_sp(&self) -> *mut usize {
        self.saved_sp.get()
    }

    pub(super) fn release_stack(&self) {
        drop(self.kernel_stack.lock().take());
    }
}
