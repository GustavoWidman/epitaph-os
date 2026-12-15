use abi::{Errno, KernelSigaction, SigaltStack, Siginfo};

/// A signal about to be handled: what the signal frame records and where
/// it goes.
pub struct SignalDelivery {
    pub info: Siginfo,
    pub action: KernelSigaction,
    /// The mask the frame saves, which `rt_sigreturn` restores.
    pub mask: u64,
    /// The alternate signal stack setting the frame saves.
    pub altstack: SigaltStack,
    /// The top of the alternate signal stack when the frame goes there;
    /// `None` puts it below the interrupted stack pointer.
    pub stack_top: Option<u64>,
    /// The kernel's own `rt_sigreturn` for the handler to return to, if the
    /// address space has one.
    pub sigreturn: Option<u64>,
}

/// What `rt_sigreturn` found in a signal frame besides the registers.
pub struct SignalReturn {
    pub mask: u64,
    pub altstack: SigaltStack,
}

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

    /// Sets the TLS base `context` restores.
    fn set_context_tls(context: &mut Self::UserContext, tls: u64);

    /// Builds the process personality's signal frame for `delivery` on the
    /// user stack, saving `frame` and the running task's FPU and SIMD
    /// registers, and points `frame` at the handler.
    fn push_signal_frame(
        frame: &mut Self::TrapFrame,
        delivery: &SignalDelivery,
    ) -> Result<(), Errno>;

    /// `rt_sigreturn`: restores `frame` and the FPU and SIMD registers from
    /// the signal frame at the user stack pointer.
    fn pop_signal_frame(frame: &mut Self::TrapFrame) -> Result<SignalReturn, Errno>;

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

    fn return_value(&self) -> u64;

    /// Puts back what the register of the return value held at the system
    /// call.
    fn restore_return(&mut self);

    fn set_sp(&mut self, sp: u64);

    /// Rewinds to the system call instruction with the call's number and
    /// first argument back in place, so the call runs again.
    fn restart_syscall(&mut self);

    /// Rewinds to the system call instruction to make call `number`
    /// instead.
    fn redirect_syscall(&mut self, number: u64);
}
