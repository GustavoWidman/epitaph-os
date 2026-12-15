/// Per-CPU registers and kernel context switching.
pub trait Context {
    /// Architecture state that lives in each CPU's per-CPU block.
    type CpuLocal: Sync;

    /// How this architecture's calls look in the kernel's code.
    const MACHINE: backtrace::Machine;

    fn new_cpu_local() -> Self::CpuLocal;

    /// Loads this CPU's tables from `local` and points the per-CPU register
    /// at `percpu`.
    ///
    /// # Safety
    ///
    /// Called once per CPU, on that CPU, with interrupts masked.
    unsafe fn install_cpu_local(local: &'static Self::CpuLocal, percpu: usize);

    /// The address `install_cpu_local` stored.
    fn percpu_base() -> usize;

    /// The stack top an entry from user space starts on.
    fn set_kernel_stack(local: &Self::CpuLocal, top: usize);

    /// Builds the frame on a fresh stack that `switch` resumes into a call
    /// of `entry(arg)`, and returns the stack pointer to resume from.
    ///
    /// # Safety
    ///
    /// `stack_top` is the 16-byte aligned top of an unused, mapped stack.
    unsafe fn initial_frame(
        stack_top: usize,
        entry: extern "C" fn(usize) -> !,
        arg: usize,
    ) -> usize;

    /// Saves the callee-saved registers on the current stack, stores the
    /// stack pointer in `*save` and resumes the context saved at `next`.
    ///
    /// # Safety
    ///
    /// `next` came from `initial_frame` or a `switch` save, and nothing else
    /// runs on either stack meanwhile.
    unsafe fn switch(save: *mut usize, next: usize);

    /// Calls `entry(arg)` on the stack that ends at `stack_top`, and comes
    /// back to the current one.
    ///
    /// # Safety
    ///
    /// `stack_top` is the 16-byte aligned top of a mapped stack that nothing
    /// uses, and the task does not switch before `entry` returns.
    unsafe fn call_on_stack(stack_top: usize, entry: extern "C" fn(usize), arg: usize);
}
