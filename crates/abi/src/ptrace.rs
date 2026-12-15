//! `ptrace`, register sets and what a core file holds: the requests,
//! options and events, and the structures that go with them.

use crate::consts::{bitflags, constants};
use crate::pod::{offsets, pod};

constants! {
    /// A `ptrace` request. Those of one architecture alone are in
    /// [`x86_64`](crate::x86_64) and [`aarch64`](crate::aarch64).
    pub struct TraceRequest(u64);
    PTRACE_TRACEME = 0;
    PTRACE_PEEKTEXT = 1;
    PTRACE_PEEKDATA = 2;
    PTRACE_PEEKUSR = 3;
    PTRACE_POKETEXT = 4;
    PTRACE_POKEDATA = 5;
    PTRACE_POKEUSR = 6;
    PTRACE_CONT = 7;
    PTRACE_KILL = 8;
    PTRACE_SINGLESTEP = 9;
    PTRACE_ATTACH = 16;
    PTRACE_DETACH = 17;
    PTRACE_SYSCALL = 24;
    PTRACE_SYSEMU = 31;
    PTRACE_SYSEMU_SINGLESTEP = 32;
    PTRACE_SETOPTIONS = 0x4200;
    PTRACE_GETEVENTMSG = 0x4201;
    PTRACE_GETSIGINFO = 0x4202;
    PTRACE_SETSIGINFO = 0x4203;
    PTRACE_GETREGSET = 0x4204;
    PTRACE_SETREGSET = 0x4205;
    PTRACE_SEIZE = 0x4206;
    PTRACE_INTERRUPT = 0x4207;
    PTRACE_LISTEN = 0x4208;
    PTRACE_PEEKSIGINFO = 0x4209;
    PTRACE_GETSIGMASK = 0x420a;
    PTRACE_SETSIGMASK = 0x420b;
    PTRACE_SECCOMP_GET_FILTER = 0x420c;
    PTRACE_SECCOMP_GET_METADATA = 0x420d;
    PTRACE_GET_SYSCALL_INFO = 0x420e;
    PTRACE_GET_RSEQ_CONFIGURATION = 0x420f;
    PTRACE_SET_SYSCALL_INFO = 0x4212;
}

constants! {
    /// What a tracer asks of a tracee with `PTRACE_SETOPTIONS`.
    pub struct TraceOptions(u32);
    PTRACE_O_TRACESYSGOOD = 1;
    PTRACE_O_TRACEFORK = 1 << 1;
    PTRACE_O_TRACEVFORK = 1 << 2;
    PTRACE_O_TRACECLONE = 1 << 3;
    PTRACE_O_TRACEEXEC = 1 << 4;
    PTRACE_O_TRACEVFORKDONE = 1 << 5;
    PTRACE_O_TRACEEXIT = 1 << 6;
    PTRACE_O_TRACESECCOMP = 1 << 7;
    PTRACE_O_EXITKILL = 1 << 20;
    PTRACE_O_SUSPEND_SECCOMP = 1 << 21;
}
bitflags!(TraceOptions);

constants! {
    /// Why a tracee stopped, besides signals and system calls.
    pub struct TraceEvent(u32);
    PTRACE_EVENT_FORK = 1;
    PTRACE_EVENT_VFORK = 2;
    PTRACE_EVENT_CLONE = 3;
    PTRACE_EVENT_EXEC = 4;
    PTRACE_EVENT_VFORK_DONE = 5;
    PTRACE_EVENT_EXIT = 6;
    PTRACE_EVENT_SECCOMP = 7;
    PTRACE_EVENT_STOP = 128;
}

constants! {
    /// The `op` of a [`SyscallInfo`].
    pub struct SyscallInfoOp(u8);
    PTRACE_SYSCALL_INFO_NONE = 0;
    PTRACE_SYSCALL_INFO_ENTRY = 1;
    PTRACE_SYSCALL_INFO_EXIT = 2;
    PTRACE_SYSCALL_INFO_SECCOMP = 3;
}

/// `PTRACE_PEEKSIGINFO_SHARED`: the signals of the process, not of the
/// thread.
pub const PTRACE_PEEKSIGINFO_SHARED: u32 = 1;

constants! {
    /// What a register set or a note in a core file holds.
    pub struct NoteType(u32);
    NT_PRSTATUS = 1;
    NT_PRFPREG = 2;
    NT_PRPSINFO = 3;
    NT_AUXV = 6;
    NT_SIGINFO = 0x5349_4749;
    NT_FILE = 0x4649_4c45;
    NT_X86_XSTATE = 0x202;
    NT_ARM_TLS = 0x401;
    NT_ARM_HW_BREAK = 0x402;
    NT_ARM_HW_WATCH = 0x403;
    NT_ARM_SYSTEM_CALL = 0x404;
}

pod! {
    /// `struct ptrace_syscall_info`. The union that ends it depends on `op`:
    /// an entry's number and six arguments, an exit's value and whether it
    /// is an error, or an entry with the filter's 16 bits after it.
    pub struct SyscallInfo {
        pub op: u8,
        pub reserved: u8,
        pub flags: u16,
        pub arch: u32,
        pub instruction_pointer: u64,
        pub stack_pointer: u64,
        pub data: [u64; 8],
    }
    size = 88;
}
offsets!(SyscallInfo {
    instruction_pointer: 8,
    data: 24
});

pod! {
    /// `struct ptrace_peeksiginfo_args`.
    pub struct PeekSiginfoArgs {
        pub off: u64,
        pub flags: u32,
        pub nr: i32,
    }
    size = 16;
}

pod! {
    /// `struct seccomp_metadata`.
    pub struct SeccompMetadata {
        pub filter_off: u64,
        pub flags: u64,
    }
    size = 16;
}

pod! {
    /// `struct ptrace_rseq_configuration`.
    pub struct RseqConfiguration {
        pub rseq_abi_pointer: u64,
        pub rseq_abi_size: u32,
        pub signature: u32,
        pub flags: u32,
        pub pad: u32,
    }
    size = 24;
}

pod! {
    /// `struct elf_prpsinfo`, the `NT_PRPSINFO` note. No uapi header has it.
    pub struct ElfPrpsinfo {
        pub pr_state: u8,
        pub pr_sname: u8,
        pub pr_zomb: u8,
        pub pr_nice: i8,
        pub _pad: u32,
        pub pr_flag: u64,
        pub pr_uid: u32,
        pub pr_gid: u32,
        pub pr_pid: i32,
        pub pr_ppid: i32,
        pub pr_pgrp: i32,
        pub pr_sid: i32,
        pub pr_fname: [u8; 16],
        pub pr_psargs: [u8; 80],
    }
    size = 136;
}

pod! {
    /// What `struct elf_prstatus`, the `NT_PRSTATUS` note, has before the
    /// general registers. After them come `pr_fpvalid` and padding. No uapi
    /// header has it.
    pub struct ElfPrstatusHead {
        pub si_signo: i32,
        pub si_code: i32,
        pub si_errno: i32,
        pub pr_cursig: i16,
        pub _pad: u16,
        pub pr_sigpend: u64,
        pub pr_sighold: u64,
        pub pr_pid: i32,
        pub pr_ppid: i32,
        pub pr_pgrp: i32,
        pub pr_sid: i32,
        pub pr_utime: crate::Timeval,
        pub pr_stime: crate::Timeval,
        pub pr_cutime: crate::Timeval,
        pub pr_cstime: crate::Timeval,
    }
    size = 112;
}
