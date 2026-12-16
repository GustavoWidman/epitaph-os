//! What a translator has to say to the kernel: a program of Epitaph's that
//! runs the Linux programs of the other architecture.
//!
//! `execve` of such a program maps it, its interpreter and its stack as that
//! architecture's Linux does, all below [`START`]. The translator goes above,
//! with a stack and a vDSO of its own, and the kernel starts it there as it
//! starts any program. Its auxiliary vector has [`AT_PROGRAM_ENTRY`] and
//! [`AT_PROGRAM_STACK`] too.
//!
//! The process is the program's: its identity, its signal handlers, what
//! `/proc` says about it. The translator turns instructions into others, and
//! makes the calls of the program with [`PROGRAM`]. The calls that it makes as
//! any other program are its own. Of those, `mmap` and `mremap` find places
//! above `START` unless an address below is given, where those of the program
//! find none whatever it asks for, and `brk` fails. Those that set signal handlers, masks
//! and stacks set the program's. Once the program has a filter of `seccomp`,
//! which looks at its calls alone, the translator's fail with `EPERM` but for
//! those that concern nothing but the memory and the threads of the process.
//!
//! What only the translator knows it has to do itself. The program's vector
//! has zeros for `AT_HWCAP` and its successors and for `AT_SYSINFO_EHDR`, to be
//! filled in before the program starts. `PROGRAM` refuses `arch_prctl`,
//! `rt_sigreturn`, `rseq` and `ptrace`. `CLONE_SETTLS` sets the thread pointer
//! of the translator's thread, and a new thread starts on the stack that the
//! call names, which is to be one of the translator's. `sigaltstack` takes the
//! program's stack pointer as its third argument.

use super::CALL;
use crate::{Pod, SigaltStack, Siginfo};

/// Where the part of the address space that a translator has starts.
pub const START: u64 = 0x7f00_0000_0000;

/// The address of the program's first instruction, in the translator's
/// auxiliary vector.
pub const AT_PROGRAM_ENTRY: u64 = 0x4550_4901;
/// The stack pointer that the program starts with.
pub const AT_PROGRAM_STACK: u64 = 0x4550_4902;

/// `install(fd)` has the programs of the other architecture run under the
/// translator in the file `fd` from their next `execve` on, and for -1 under
/// none, so that they fail with `ENOEXEC`. It takes `CAP_SYS_ADMIN` over the
/// whole system.
pub const INSTALL: u64 = CALL + 4;
/// `thread(area)` gives the calling thread its [`Area`]. Each thread needs
/// one of its own and has none at first, but for the child of a `fork`, whose
/// area is at the address of its parent's.
pub const THREAD: u64 = CALL + 5;
/// `signal(delivery, raised, sp)` takes a signal for the program, whose stack
/// pointer is `sp`, and does what there is to do about it. Returns 1 if that
/// is to run a handler, for which the [`Delivery`] says the rest, and 0 if no
/// signal is left. `raised` is 0 or the `siginfo` of a fault of the program,
/// which comes before other signals.
pub const SIGNAL: u64 = CALL + 6;
/// `restore(mask, stack, sp)` is what `rt_sigreturn` does besides setting the
/// registers: the signal mask, and the `stack_t` at `stack` unless the program,
/// with the stack pointer `sp`, is on the alternate stack.
pub const RESTORE: u64 = CALL + 7;

/// Added to a number that the program has for a call: makes the call as its
/// Linux does, with the arguments and the result in the registers of the
/// translator's. Fails with [`INTERRUPTED`] if the program's result depends on
/// how a signal is handled, which the next [`SIGNAL`] says, or if one came
/// before the call whose handler runs first.
pub const PROGRAM: u64 = CALL | 1 << 27;
pub const INTERRUPTED: i32 = 4095;

/// What a thread of a translator shares with the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Area {
    /// 0, [`SIGNALLED`] or [`GONE`]. Only the thread itself and the kernel on
    /// its behalf write it.
    pub state: u32,
    pub reserved: u32,
    /// Where the thread goes on after a fault in user mode, with the registers
    /// that a handler of a signal has in a program that is not translated: the
    /// signal, its `siginfo` and a `ucontext`, which `rt_sigreturn` takes. The
    /// kernel sets it to 0 then, and a fault that finds 0 ends the process.
    pub handler: u64,
    /// The end of the stack for that.
    pub stack: u64,
}

/// Signals wait for the thread that the program has handlers for. They no
/// longer interrupt its own calls, and it is to set the state to 0 and call
/// [`SIGNAL`] before long. The calls of the program fail with [`INTERRUPTED`]
/// until then. What other signals do, the kernel does by itself.
pub const SIGNALLED: u32 = 1;
/// The thread ends or runs another program, and its memory here can have
/// another use. Nobody hears of its end before.
pub const GONE: u32 = 2;

/// How to run a handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Delivery {
    pub info: Siginfo,
    pub handler: u64,
    /// The `SA_` flags.
    pub flags: u64,
    pub restorer: u64,
    /// What the frame says of the signal mask and of the alternate stack.
    pub mask: u64,
    pub altstack: SigaltStack,
    /// The end of the stack that the frame goes on, or 0 for the one that the
    /// program is on.
    pub stack: u64,
    /// What becomes of a call that failed with [`INTERRUPTED`], before the
    /// handler runs. It is there even if no handler is to run.
    pub call: u32,
    pub reserved: u32,
}

/// There was none.
pub const NO_CALL: u32 = 0;
/// It fails with `EINTR`.
pub const FAILS: u32 = 1;
/// The program makes it again.
pub const REPEATS: u32 = 2;
/// The program makes `restart_syscall` instead.
pub const RESUMES: u32 = 3;

// SAFETY: integers without padding.
unsafe impl Pod for Area {}
// SAFETY: as above.
unsafe impl Pod for Delivery {}

const _: () = assert!(size_of::<Area>() == 24 && size_of::<Delivery>() == 200);
