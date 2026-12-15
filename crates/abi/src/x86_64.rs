//! Layouts specific to [`Personality::LinuxX86_64`](crate::Personality::LinuxX86_64).

use crate::ipc::IpcPerm;
use crate::pod::{offsets, pod};
use crate::types::SigaltStack;

pod! {
    /// `struct stat`.
    pub struct Stat {
        pub st_dev: u64,
        pub st_ino: u64,
        pub st_nlink: u64,
        pub st_mode: u32,
        pub st_uid: u32,
        pub st_gid: u32,
        pub __pad0: u32,
        pub st_rdev: u64,
        pub st_size: i64,
        pub st_blksize: i64,
        pub st_blocks: i64,
        pub st_atime: u64,
        pub st_atime_nsec: u64,
        pub st_mtime: u64,
        pub st_mtime_nsec: u64,
        pub st_ctime: u64,
        pub st_ctime_nsec: u64,
        pub __unused: [i64; 3],
    }
    size = 144;
}
offsets!(Stat {
    st_nlink: 16,
    st_mode: 24,
    st_size: 48,
    st_atime: 72
});

pod! {
    /// `struct epoll_event`, packed on `x86_64`.
    #[repr(packed)]
    pub struct EpollEvent {
        pub events: u32,
        pub data: u64,
    }
    size = 12;
}
offsets!(EpollEvent { data: 4 });

/// `FP_XSTATE_MAGIC1`: marks [`FpxSwBytes`] as describing an XSAVE area.
pub const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
/// `FP_XSTATE_MAGIC2`: follows the XSAVE area in the signal frame.
pub const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;

pod! {
    /// `struct _fpx_sw_bytes`: the software-reserved tail of the FXSAVE area
    /// that describes any extended state after it.
    pub struct FpxSwBytes {
        pub magic1: u32,
        pub extended_size: u32,
        pub xfeatures: u64,
        pub xstate_size: u32,
        pub padding: [u32; 7],
    }
    size = 48;
}

pod! {
    /// `struct _fpstate_64`: the 512-byte FXSAVE image in a signal frame.
    pub struct Fpstate {
        pub cwd: u16,
        pub swd: u16,
        pub twd: u16,
        pub fop: u16,
        pub rip: u64,
        pub rdp: u64,
        pub mxcsr: u32,
        pub mxcsr_mask: u32,
        pub st_space: [u32; 32],
        pub xmm_space: [u32; 64],
        pub reserved2: [u32; 12],
        pub sw_reserved: FpxSwBytes,
    }
    size = 512;
}
offsets!(Fpstate {
    mxcsr: 24,
    st_space: 32,
    xmm_space: 160,
    sw_reserved: 464
});

pod! {
    /// `struct sigcontext`: the registers a signal frame saves.
    pub struct Sigcontext {
        pub r8: u64,
        pub r9: u64,
        pub r10: u64,
        pub r11: u64,
        pub r12: u64,
        pub r13: u64,
        pub r14: u64,
        pub r15: u64,
        pub rdi: u64,
        pub rsi: u64,
        pub rbp: u64,
        pub rbx: u64,
        pub rdx: u64,
        pub rax: u64,
        pub rcx: u64,
        pub rsp: u64,
        pub rip: u64,
        pub eflags: u64,
        pub cs: u16,
        pub gs: u16,
        pub fs: u16,
        pub ss: u16,
        pub err: u64,
        pub trapno: u64,
        pub oldmask: u64,
        pub cr2: u64,
        /// User address of the [`Fpstate`], or zero.
        pub fpstate: u64,
        pub reserved1: [u64; 8],
    }
    size = 256;
}
offsets!(Sigcontext {
    rip: 128,
    eflags: 136,
    cs: 144,
    err: 152,
    fpstate: 184
});

pod! {
    /// `struct ucontext`.
    pub struct Ucontext {
        pub uc_flags: u64,
        pub uc_link: u64,
        pub uc_stack: SigaltStack,
        pub uc_mcontext: Sigcontext,
        pub uc_sigmask: u64,
    }
    size = 304;
}
offsets!(Ucontext {
    uc_mcontext: 40,
    uc_sigmask: 296
});

pod! {
    /// `struct semid64_ds`.
    pub struct SemidDs {
        pub sem_perm: IpcPerm,
        pub sem_otime: i64,
        pub __unused1: u64,
        pub sem_ctime: i64,
        pub __unused2: u64,
        pub sem_nsems: u64,
        pub __unused3: u64,
        pub __unused4: u64,
    }
    size = 104;
}

/// The `ptrace` requests of `x86_64` alone.
pub const PTRACE_GETREGS: u64 = 12;
pub const PTRACE_SETREGS: u64 = 13;
pub const PTRACE_GETFPREGS: u64 = 14;
pub const PTRACE_SETFPREGS: u64 = 15;
pub const PTRACE_OLDSETOPTIONS: u64 = 21;
pub const PTRACE_ARCH_PRCTL: u64 = 30;

pod! {
    /// `struct user_regs_struct`, the `NT_PRSTATUS` register set. The header
    /// that has it, `sys/user.h`, is the C library's.
    pub struct UserRegs {
        pub r15: u64,
        pub r14: u64,
        pub r13: u64,
        pub r12: u64,
        pub rbp: u64,
        pub rbx: u64,
        pub r11: u64,
        pub r10: u64,
        pub r9: u64,
        pub r8: u64,
        pub rax: u64,
        pub rcx: u64,
        pub rdx: u64,
        pub rsi: u64,
        pub rdi: u64,
        pub orig_rax: u64,
        pub rip: u64,
        pub cs: u64,
        pub eflags: u64,
        pub rsp: u64,
        pub ss: u64,
        pub fs_base: u64,
        pub gs_base: u64,
        pub ds: u64,
        pub es: u64,
        pub fs: u64,
        pub gs: u64,
    }
    size = 216;
}
