//! Layouts specific to [`Personality::LinuxAarch64`](crate::Personality::LinuxAarch64).

pub mod cache;
pub mod hwcap;

use crate::ipc::IpcPerm;
use crate::pod::{offsets, pod};
use crate::types::SigaltStack;

pod! {
    /// `struct stat`, the asm-generic layout.
    pub struct Stat {
        pub st_dev: u64,
        pub st_ino: u64,
        pub st_mode: u32,
        pub st_nlink: u32,
        pub st_uid: u32,
        pub st_gid: u32,
        pub st_rdev: u64,
        pub __pad1: u64,
        pub st_size: i64,
        pub st_blksize: i32,
        pub __pad2: i32,
        pub st_blocks: i64,
        pub st_atime: i64,
        pub st_atime_nsec: u64,
        pub st_mtime: i64,
        pub st_mtime_nsec: u64,
        pub st_ctime: i64,
        pub st_ctime_nsec: u64,
        pub __unused4: u32,
        pub __unused5: u32,
    }
    size = 128;
}
offsets!(Stat {
    st_mode: 16,
    st_size: 48,
    st_blocks: 64,
    st_atime: 72
});

pod! {
    /// `struct epoll_event`, naturally aligned.
    pub struct EpollEvent {
        pub events: u32,
        pub _pad: u32,
        pub data: u64,
    }
    size = 16;
}
offsets!(EpollEvent { data: 8 });

/// `FPSIMD_MAGIC`: tags an [`FpsimdContext`] record.
pub const FPSIMD_MAGIC: u32 = 0x4650_8001;
/// `ESR_MAGIC`: tags an [`EsrContext`] record.
pub const ESR_MAGIC: u32 = 0x4553_5201;

pod! {
    /// `struct _aarch64_ctx`: the header of each record in
    /// [`Sigcontext::__reserved`]. A zero header ends the list.
    pub struct Aarch64Ctx {
        pub magic: u32,
        pub size: u32,
    }
    size = 8;
}

pod! {
    /// `struct fpsimd_context`: the FP/SIMD register record.
    pub struct FpsimdContext {
        pub head: Aarch64Ctx,
        pub fpsr: u32,
        pub fpcr: u32,
        pub vregs: [u128; 32],
    }
    size = 528;
}
offsets!(FpsimdContext { fpsr: 8, vregs: 16 });

pod! {
    /// `struct esr_context`: the fault syndrome record.
    pub struct EsrContext {
        pub head: Aarch64Ctx,
        pub esr: u64,
    }
    size = 16;
}

pod! {
    /// The 4096-byte, 16-aligned record area of [`Sigcontext`].
    #[repr(align(16))]
    pub struct SigcontextReserved {
        pub bytes: [u8; 4096],
    }
    size = 4096;
}

pod! {
    /// `struct sigcontext`: general registers, then a list of records.
    pub struct Sigcontext {
        pub fault_address: u64,
        pub regs: [u64; 31],
        pub sp: u64,
        pub pc: u64,
        pub pstate: u64,
        pub _pad: u64,
        pub __reserved: SigcontextReserved,
    }
    size = 4384;
}
offsets!(Sigcontext {
    regs: 8,
    sp: 256,
    pc: 264,
    pstate: 272,
    __reserved: 288
});

pod! {
    /// `struct ucontext`. The signal mask has room for glibc's 1024-bit set.
    pub struct Ucontext {
        pub uc_flags: u64,
        pub uc_link: u64,
        pub uc_stack: SigaltStack,
        pub uc_sigmask: u64,
        pub __unused: [u8; 120],
        pub _pad: u64,
        pub uc_mcontext: Sigcontext,
    }
    size = 4560;
}
offsets!(Ucontext {
    uc_sigmask: 40,
    uc_mcontext: 176
});

pod! {
    /// `struct semid64_ds`.
    pub struct SemidDs {
        pub sem_perm: IpcPerm,
        pub sem_otime: i64,
        pub sem_ctime: i64,
        pub sem_nsems: u64,
        pub __unused3: u64,
        pub __unused4: u64,
    }
    size = 88;
}

pod! {
    /// `struct user_pt_regs`, the `NT_PRSTATUS` register set.
    pub struct UserPtRegs {
        pub regs: [u64; 31],
        pub sp: u64,
        pub pc: u64,
        pub pstate: u64,
    }
    size = 272;
}

pod! {
    /// `struct user_fpsimd_state`, the `NT_PRFPREG` register set.
    pub struct UserFpsimdState {
        pub vregs: [u128; 32],
        pub fpsr: u32,
        pub fpcr: u32,
        pub __reserved: [u32; 2],
    }
    size = 528;
}

pod! {
    /// One hardware breakpoint or watchpoint.
    pub struct UserDebugRegister {
        pub addr: u64,
        pub ctrl: u32,
        pub pad: u32,
    }
    size = 16;
}

pod! {
    /// `struct user_hwdebug_state`, the `NT_ARM_HW_BREAK` and
    /// `NT_ARM_HW_WATCH` register sets.
    pub struct UserHwdebugState {
        pub dbg_info: u32,
        pub pad: u32,
        pub dbg_regs: [UserDebugRegister; 16],
    }
    size = 264;
}
