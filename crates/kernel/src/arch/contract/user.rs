use abi::{Errno, KernelSigaction, SigaltStack, Siginfo};
use errata::branches::Step;
use ptrace::{CallSide, RestartCode};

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

/// Whether loads may run ahead of earlier stores with unknown addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreBypass {
    /// The CPUs do not do it.
    Never,
    /// They do, and the kernel cannot keep them from it, or not for one
    /// thread.
    Always,
    /// [`TrapFrame::set_store_bypass`] says so for each thread.
    ByThread,
}

/// Whether the CPU guesses the indirect branches of one program from those of
/// another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchGuesses {
    /// The kernel does not say, as Linux does not on this architecture.
    Unknown,
    Never,
    /// It does, and the kernel does nothing about it.
    Always,
    /// [`User::guard_branches`] keeps those apart that ask.
    ByThread,
}

/// Entering user mode, and the user state a task carries between entries.
pub trait User {
    /// The registers an entry from user space saves at the top of the
    /// task's kernel stack, and the return to user space restores.
    type TrapFrame: TrapFrame;

    /// The user state that lives in the CPU while the task runs and in the
    /// task while it does not: FPU and SIMD registers, the TLS base, and
    /// that of GS on `x86_64`.
    type UserContext: Send;

    /// The state a new program starts with: an empty FPU and no TLS.
    fn new_user_context() -> Self::UserContext;

    /// A copy of `context` for the next kernel, or `ENOMEM`.
    fn copy_user_context(context: &Self::UserContext) -> Result<Self::UserContext, Errno>;

    /// Saves the CPU's user state into `context`.
    ///
    /// # Safety
    ///
    /// Nothing else touches `context` meanwhile.
    unsafe fn save_user_context(context: *mut Self::UserContext);

    /// [`Self::save_user_context`], but it may leave out what `context` has
    /// already.
    ///
    /// # Safety
    ///
    /// As for `save_user_context`. If `context`, or another that was in the
    /// same memory, is what this CPU last loaded, nothing wrote to it since.
    unsafe fn update_user_context(context: *mut Self::UserContext) {
        // SAFETY: the caller's.
        unsafe { Self::save_user_context(context) }
    }

    /// Loads `context` into the CPU.
    ///
    /// # Safety
    ///
    /// Nothing else writes `context` meanwhile.
    unsafe fn restore_user_context(context: *const Self::UserContext);

    /// Whether the CPU has the registers that [`Self::restore_user_context`]
    /// of `context` loads, for a check of who leaves that out. Runs with
    /// interrupts masked.
    #[cfg(debug_assertions)]
    fn has_user_context(context: &Self::UserContext) -> bool;

    /// Whether a program may have `tls` as its TLS base. `x86_64` takes user
    /// addresses: the CPU faults in the kernel when it loads one that is not
    /// canonical. `TPIDR_EL0` holds any value.
    fn takes_tls(tls: u64) -> bool;

    /// The running task's TLS base: `FS_BASE` or `TPIDR_EL0`.
    fn tls() -> u64;

    fn set_tls(value: u64);

    /// The TLS base `context` restores.
    fn context_tls(context: &Self::UserContext) -> u64;

    /// Sets the TLS base `context` restores.
    fn set_context_tls(context: &mut Self::UserContext, tls: u64);

    /// The running thread's base of GS, the other segment through which a
    /// program on `x86_64` reaches data of its own. `EINVAL` elsewhere.
    fn gs_base() -> Result<u64, Errno> {
        Err(Errno::EINVAL)
    }

    /// `EPERM` for a base that is no user address.
    fn set_gs_base(_base: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }

    /// The base of GS that `context` restores.
    fn context_gs_base(_context: &Self::UserContext) -> Result<u64, Errno> {
        Err(Errno::EINVAL)
    }

    /// Sets the base of GS that `context` restores, as [`Self::set_gs_base`].
    fn set_context_gs_base(_context: &mut Self::UserContext, _base: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }

    /// Which registers programs have, as the bits of `XCR0`. Only `x86_64`
    /// has calls that tell.
    fn register_features() -> u64;

    /// What a program learns of the CPU from `AT_HWCAP`, `AT_HWCAP2` and
    /// `AT_HWCAP3`.
    fn hwcaps() -> [u64; 3];

    /// What the CPUs that are up do about it.
    fn store_bypass() -> StoreBypass;

    fn branch_guesses() -> BranchGuesses {
        BranchGuesses::Unknown
    }

    /// Does `step` before another thread runs on this CPU, whose interrupts are
    /// masked. `is_guarded` says whether that one asked to be kept apart.
    fn guard_branches(_step: Step, _is_guarded: bool) {}

    /// The size of a stack that a signal frame of this CPU fits on, which is
    /// `AT_MINSIGSTKSZ`.
    fn least_signal_stack() -> u64;

    /// Builds the process personality's signal frame for `delivery` on the
    /// user stack, saving `frame` and the running task's FPU and SIMD
    /// registers, and points `frame` at the handler. Fails with `EINVAL` if
    /// the CPU cannot go to the address of the handler.
    fn push_signal_frame(
        frame: &mut Self::TrapFrame,
        delivery: &SignalDelivery,
    ) -> Result<(), Errno>;

    /// `rt_sigreturn`: restores `frame` and the FPU and SIMD registers from
    /// the signal frame at the user stack pointer. Of a frame that is no good,
    /// `frame` may have the registers before that shows.
    fn pop_signal_frame(frame: &mut Self::TrapFrame) -> Result<SignalReturn, Errno>;

    /// The page past the end of a program's addresses that it may still jump
    /// into for a few calls, `[vsyscall]`.
    fn vsyscall_page() -> Option<u64> {
        None
    }

    /// Whether the fault of the program at `frame`, which jumped to `address`
    /// past the end of its own, was such a call. The call is made then, or a
    /// signal says what is wrong with it.
    fn enter_vsyscall(_frame: &mut Self::TrapFrame, _address: u64) -> bool {
        false
    }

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

    /// The registers that a sample of `perf_event_open` can have, a bit for
    /// each by its number.
    const SAMPLED: u64;

    /// The register with one of those numbers.
    fn sampled(&self, number: u32) -> u64;

    /// Where compilers keep the frame of the function that runs, if they do.
    fn frame_pointer(&self) -> u64;

    fn pc(&self) -> u64;

    fn set_pc(&mut self, pc: u64);

    fn sp(&self) -> u64;

    /// The number of the system call, or all ones for an entry that was
    /// none.
    fn syscall_number(&self) -> u64;

    /// Has the thread make call `number`, or none if it is negative.
    fn set_syscall_number(&mut self, number: u64);

    /// Has the frame show no system call once its thread takes signals, where
    /// the architecture does so.
    fn forget_syscall(&mut self);

    fn syscall_args(&self) -> [u64; 6];

    fn set_syscall_args(&mut self, args: [u64; 6]);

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

    /// Puts in the register of the result what a tracer, or the program if
    /// nothing runs the call, finds there before the call.
    fn begin_call(&mut self);

    /// Takes the first argument from where a tracer may have changed it.
    fn resume_call(&mut self);

    /// Shows a tracer which side of a call the thread stands at, where the
    /// architecture has a register for that, and returns what that held.
    fn show_side(&mut self, side: CallSide) -> u64;

    /// Takes back [`TrapFrame::show_side`].
    fn hide_side(&mut self, held: u64);

    /// Makes the registers say that a call restarts as `code` says, the way
    /// a tracer finds them at a stop after the call.
    fn show_restart(&mut self, code: RestartCode);

    /// Takes back [`TrapFrame::show_restart`] of `shown`, if anything was,
    /// and returns how the call restarts after what the tracer did.
    fn hide_restart(&mut self, shown: Option<RestartCode>) -> Option<RestartCode>;

    /// Whether the CPU stops after the next instruction.
    fn steps(&self) -> bool;

    fn set_steps(&mut self, steps: bool);

    /// Lets loads run ahead of earlier stores with unknown addresses, or not.
    /// It does nothing unless [`User::store_bypass`] has it by thread.
    fn set_store_bypass(&mut self, allowed: bool);
}
