#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_trap.asm"));

use core::arch::asm;

use super::{
    cpu::{read_msr, write_msr},
    gdt::{KERNEL_CODE_SELECTOR, USER_CODE_SELECTOR, USER_DATA_SELECTOR},
    X86_64,
};
use crate::{arch::contract::user, mm::USER_END};

const IA32_EFER: u32 = 0xc000_0080;
const IA32_STAR: u32 = 0xc000_0081;
const IA32_LSTAR: u32 = 0xc000_0082;
const IA32_FMASK: u32 = 0xc000_0084;
const IA32_FS_BASE: u32 = 0xc000_0100;
const EFER_SCE: u64 = 1 << 0;

const RFLAGS_RESERVED: u64 = 1 << 1;
const RFLAGS_TF: u64 = 1 << 8;
const RFLAGS_IF: u64 = 1 << 9;
const RFLAGS_DF: u64 = 1 << 10;
const RFLAGS_IOPL: u64 = 3 << 12;
const RFLAGS_NT: u64 = 1 << 14;
const RFLAGS_RF: u64 = 1 << 16;
const RFLAGS_AC: u64 = 1 << 18;

const CR0_MP: u64 = 1 << 1;
const CR0_EM: u64 = 1 << 2;
const CR0_TS: u64 = 1 << 3;
const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;

/// The x87 control word and MXCSR a new program starts with: every
/// exception masked, round to nearest.
const FCW_DEFAULT: u16 = 0x037f;
const MXCSR_DEFAULT: u32 = 0x1f80;

unsafe extern "C" {
    fn x86_64_syscall_entry();
    fn x86_64_enter_user(frame: *const TrapFrame) -> !;
}

/// The registers of a trap from user space, or of an interrupt or
/// exception in the kernel, at the top of the kernel stack.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    /// The system call number, which `rax` loses to the result, or all
    /// ones for any other entry.
    pub orig_rax: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

impl TrapFrame {
    pub(super) fn is_from_user(&self) -> bool {
        self.cs & 3 == 3
    }

    /// Whether `sysret` restores this frame exactly: it can only return
    /// to a user address with the selectors `syscall` came in with, and
    /// it drops RF.
    fn sysret_restores(&self) -> bool {
        self.rip < USER_END
            && self.cs == u64::from(USER_CODE_SELECTOR)
            && self.ss == u64::from(USER_DATA_SELECTOR)
            && self.rflags & (RFLAGS_TF | RFLAGS_RF) == 0
    }
}

impl user::TrapFrame for TrapFrame {
    fn new_user(entry: u64, stack: u64) -> Self {
        Self {
            rip: entry,
            cs: u64::from(USER_CODE_SELECTOR),
            rflags: RFLAGS_IF | RFLAGS_RESERVED,
            rsp: stack,
            ss: u64::from(USER_DATA_SELECTOR),
            orig_rax: u64::MAX,
            ..Self::default()
        }
    }

    fn pc(&self) -> u64 {
        self.rip
    }

    fn sp(&self) -> u64 {
        self.rsp
    }

    fn syscall_number(&self) -> u64 {
        self.orig_rax
    }

    fn syscall_args(&self) -> [u64; 6] {
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9]
    }

    fn set_return(&mut self, value: u64) {
        self.rax = value;
    }
}

/// The FXSAVE image of the x87, MMX and SSE registers, and `FS_BASE`.
/// The kernel never enables XSAVE, so no program sees AVX and this is all
/// the vector state there is.
#[repr(C, align(16))]
pub struct UserContext {
    fxsave: [u8; 512],
    tls: u64,
}

impl user::User for X86_64 {
    type TrapFrame = TrapFrame;
    type UserContext = UserContext;

    fn new_user_context() -> UserContext {
        let mut fxsave = [0u8; 512];
        fxsave[0..2].copy_from_slice(&FCW_DEFAULT.to_le_bytes());
        fxsave[24..28].copy_from_slice(&MXCSR_DEFAULT.to_le_bytes());
        UserContext { fxsave, tls: 0 }
    }

    unsafe fn save_user_context(context: *mut UserContext) {
        unsafe {
            asm!("fxsave64 [{}]", in(reg) &raw mut (*context).fxsave, options(nostack, preserves_flags));
            (*context).tls = read_msr(IA32_FS_BASE);
        }
    }

    unsafe fn restore_user_context(context: *const UserContext) {
        unsafe {
            asm!("fxrstor64 [{}]", in(reg) &raw const (*context).fxsave, options(readonly, nostack, preserves_flags));
            write_msr(IA32_FS_BASE, (*context).tls);
        }
    }

    fn tls() -> u64 {
        read_msr(IA32_FS_BASE)
    }

    fn set_tls(value: u64) {
        write_msr(IA32_FS_BASE, value);
    }

    unsafe fn enter_user(frame: *const TrapFrame) -> ! {
        unsafe { x86_64_enter_user(frame) }
    }
}

/// Turns on SSE for user code and the `syscall` instruction. Runs on each
/// CPU.
pub(super) fn init_cpu() {
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 = (cr0 | CR0_MP) & !(CR0_EM | CR0_TS);
        asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags));
        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= CR4_OSFXSR | CR4_OSXMMEXCPT;
        asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
    }
    write_msr(IA32_EFER, read_msr(IA32_EFER) | EFER_SCE);
    // `syscall` loads CS from STAR[47:32] and SS from that plus 8; `sysret`
    // loads them from STAR[63:48] plus 16 and plus 8.
    let sysret_base = u64::from(USER_DATA_SELECTOR & !3) - 8;
    write_msr(
        IA32_STAR,
        (sysret_base << 48) | (u64::from(KERNEL_CODE_SELECTOR) << 32),
    );
    write_msr(IA32_LSTAR, x86_64_syscall_entry as *const () as u64);
    write_msr(
        IA32_FMASK,
        RFLAGS_TF | RFLAGS_IF | RFLAGS_DF | RFLAGS_IOPL | RFLAGS_NT | RFLAGS_AC,
    );
}

/// Returns whether the exit must use `iretq` rather than `sysretq`.
#[unsafe(no_mangle)]
extern "C" fn x86_64_syscall(frame: &mut TrapFrame) -> bool {
    crate::trap::syscall(frame);
    !frame.sysret_restores()
}
