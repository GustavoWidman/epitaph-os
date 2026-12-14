/// Entering user mode, and the user state a task carries between entries.
pub trait User {
    /// The registers an entry from user space saves at the top of the
    /// task's kernel stack, and the return to user space restores.
    type TrapFrame: TrapFrame;

    /// The user state that lives in the CPU while the task runs and in the
    /// task while it does not: FPU and SIMD registers and the TLS base.
    type UserContext: Send;

    /// The state a new program starts with: an empty FPU and no TLS.
    fn new_user_context() -> Self::UserContext;

    /// Saves the CPU's user state into `context`.
    ///
    /// # Safety
    ///
    /// Nothing else touches `context` meanwhile.
    unsafe fn save_user_context(context: *mut Self::UserContext);

    /// Loads `context` into the CPU.
    ///
    /// # Safety
    ///
    /// Nothing else writes `context` meanwhile.
    unsafe fn restore_user_context(context: *const Self::UserContext);

    /// The running task's TLS base: `FS_BASE` or `TPIDR_EL0`.
    fn tls() -> u64;

    fn set_tls(value: u64);

    /// Restores `frame` and drops to user mode, with this stack empty above
    /// the frame.
    ///
    /// # Safety
    ///
    /// `frame` is the trap frame at the top of the current task's kernel
    /// stack, interrupts are masked, and the user address space is active.
    unsafe fn enter_user(frame: *const Self::TrapFrame) -> !;
}

/// The saved user registers, through the names the syscall layer uses.
pub trait TrapFrame: Sized {
    /// A frame that starts a program at `entry` with its stack at `stack`
    /// and every other register zero.
    fn new_user(entry: u64, stack: u64) -> Self;

    fn pc(&self) -> u64;

    fn sp(&self) -> u64;

    fn syscall_number(&self) -> u64;

    fn syscall_args(&self) -> [u64; 6];

    fn set_return(&mut self, value: u64);
}
