#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_trap.asm"));

use core::{
    arch::asm,
    mem::offset_of,
    sync::atomic::{AtomicU32, Ordering},
};

use super::{
    context::IA32_KERNEL_GS_BASE,
    control,
    cpu::{read_msr, write_msr},
    fpu::{self, Area},
    gdt::{KERNEL_CODE_SELECTOR, USER_CODE_SELECTOR, USER_DATA_SELECTOR},
    X86_64,
};
use abi::Errno;
use errata::{branches::Step, leaks::Leak};
use ptrace::{
    xsave::{Layout, SSE, X87},
    CallSide, RestartCode,
};

use crate::{
    arch::{contract::user, Arch, BranchGuesses, Cpu, SignalDelivery, SignalReturn, StoreBypass},
    mm::USER_END,
    percpu::{self, PerCpu},
};

const IA32_STAR: u32 = 0xc000_0081;
const IA32_LSTAR: u32 = 0xc000_0082;
const IA32_FMASK: u32 = 0xc000_0084;
const IA32_FS_BASE: u32 = 0xc000_0100;

const RFLAGS_RESERVED: u64 = 1 << 1;
pub(super) const RFLAGS_TF: u64 = 1 << 8;
const RFLAGS_IF: u64 = 1 << 9;
pub(super) const RFLAGS_DF: u64 = 1 << 10;
const RFLAGS_IOPL: u64 = 3 << 12;
const RFLAGS_NT: u64 = 1 << 14;
pub(super) const RFLAGS_RF: u64 = 1 << 16;
const RFLAGS_AC: u64 = 1 << 18;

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
    /// to a user address with the selectors `syscall` came in with, it
    /// drops RF, and it loads `rip` from `rcx` and `rflags` from `r11`,
    /// so those must already match, as after any plain system call.
    fn sysret_restores(&self) -> bool {
        self.rip < USER_END
            && self.cs == u64::from(USER_CODE_SELECTOR)
            && self.ss == u64::from(USER_DATA_SELECTOR)
            && self.rflags & (RFLAGS_TF | RFLAGS_RF) == 0
            && self.rcx == self.rip
            && self.r11 == self.rflags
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

    fn set_pc(&mut self, pc: u64) {
        self.rip = pc;
    }

    fn sp(&self) -> u64 {
        self.rsp
    }

    fn syscall_number(&self) -> u64 {
        self.orig_rax
    }

    fn set_syscall_number(&mut self, number: u64) {
        self.orig_rax = number;
    }

    fn forget_syscall(&mut self) {}

    fn syscall_args(&self) -> [u64; 6] {
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9]
    }

    fn set_syscall_args(&mut self, args: [u64; 6]) {
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9] = args;
    }

    fn set_return(&mut self, value: u64) {
        self.rax = value;
    }

    fn return_value(&self) -> u64 {
        self.rax
    }

    fn restore_return(&mut self) {
        self.rax = self.orig_rax;
    }

    fn set_sp(&mut self, sp: u64) {
        self.rsp = sp;
    }

    /// `syscall` is two bytes long. A debugger may have set a `rip` with no
    /// room before it.
    fn restart_syscall(&mut self) {
        self.rax = self.orig_rax;
        self.rip = self.rip.wrapping_sub(2);
    }

    fn redirect_syscall(&mut self, number: u64) {
        self.rax = number;
        self.rip = self.rip.wrapping_sub(2);
    }

    fn begin_call(&mut self) {
        self.rax = -(Errno::ENOSYS as i64) as u64;
    }

    fn resume_call(&mut self) {}

    fn show_side(&mut self, _side: CallSide) -> u64 {
        0
    }

    fn hide_side(&mut self, _held: u64) {}

    fn show_restart(&mut self, code: RestartCode) {
        self.rax = code.value();
    }

    /// The registers alone decide: a debugger that puts back those of an
    /// interrupted call has it restart.
    fn hide_restart(&mut self, _shown: Option<RestartCode>) -> Option<RestartCode> {
        RestartCode::from_value(self.rax).filter(|_| self.orig_rax as i32 >= 0)
    }

    fn steps(&self) -> bool {
        self.rflags & RFLAGS_TF != 0
    }

    fn set_steps(&mut self, steps: bool) {
        self.rflags &= !RFLAGS_TF;
        if steps {
            self.rflags |= RFLAGS_TF;
        }
    }

    fn set_store_bypass(&mut self, _allowed: bool) {}
}

/// The registers that only programs use, and the bases of FS and GS.
pub struct UserContext {
    pub(super) registers: Area,
    pub(super) tls: u64,
    pub(super) gs_base: u64,
}

/// `CpuLocal::gs_base` of the CPU that runs the caller, in one instruction, as
/// the task may move to another CPU between two. The CPU itself has this base
/// or 0: a program may load a segment into GS, and the base of each is 0.
fn known_gs_base() -> u64 {
    let base: u64;
    // SAFETY: GS is the CPU's block.
    unsafe {
        asm!(
            "mov {}, gs:[{}]",
            out(reg) base,
            const offset_of!(PerCpu, arch.gs_base),
            options(readonly, nostack, preserves_flags),
        )
    };
    base
}

/// The program's base of GS. Only a program that has one makes the CPU tell.
fn read_gs_base() -> u64 {
    if known_gs_base() == 0 {
        return 0;
    }
    let enabled = X86_64::cpu().disable_interrupts();
    let base = read_msr(IA32_KERNEL_GS_BASE);
    percpu::this().arch.gs_base.store(base, Ordering::Relaxed);
    X86_64::cpu().restore_interrupts(enabled);
    base
}

/// Gives the program `base`, a user address. The entry of an NMI takes one in
/// the upper half for the kernel's. After [`read_gs_base`], or for 0, it writes
/// nothing if the CPU has the base already.
fn write_gs_base(base: u64) {
    if known_gs_base() == base {
        return;
    }
    let enabled = X86_64::cpu().disable_interrupts();
    write_msr(IA32_KERNEL_GS_BASE, base);
    percpu::this().arch.gs_base.store(base, Ordering::Relaxed);
    X86_64::cpu().restore_interrupts(enabled);
}

impl user::User for X86_64 {
    type TrapFrame = TrapFrame;
    type UserContext = UserContext;

    fn new_user_context() -> UserContext {
        UserContext {
            registers: Area::new(),
            tls: 0,
            gs_base: 0,
        }
    }

    unsafe fn save_user_context(context: *mut UserContext) {
        // SAFETY: nothing else touches it.
        let context = unsafe { &mut *context };
        context.registers.save();
        context.tls = read_msr(IA32_FS_BASE);
        context.gs_base = read_gs_base();
    }

    unsafe fn update_user_context(context: *mut UserContext) {
        // SAFETY: nothing else touches it.
        let context = unsafe { &mut *context };
        // SAFETY: the caller's.
        unsafe { context.registers.update() };
        context.tls = read_msr(IA32_FS_BASE);
        context.gs_base = read_gs_base();
    }

    unsafe fn restore_user_context(context: *const UserContext) {
        // SAFETY: nothing writes it meanwhile.
        let context = unsafe { &*context };
        context.registers.load();
        write_msr(IA32_FS_BASE, context.tls);
        write_gs_base(context.gs_base);
    }

    fn takes_tls(tls: u64) -> bool {
        tls < USER_END
    }

    fn tls() -> u64 {
        read_msr(IA32_FS_BASE)
    }

    fn set_tls(value: u64) {
        write_msr(IA32_FS_BASE, value);
    }

    fn context_tls(context: &UserContext) -> u64 {
        context.tls
    }

    fn set_context_tls(context: &mut UserContext, tls: u64) {
        context.tls = tls;
    }

    fn gs_base() -> Result<u64, Errno> {
        Ok(read_gs_base())
    }

    fn set_gs_base(base: u64) -> Result<(), Errno> {
        if base >= USER_END {
            return Err(Errno::EPERM);
        }
        read_gs_base();
        write_gs_base(base);
        Ok(())
    }

    fn context_gs_base(context: &UserContext) -> Result<u64, Errno> {
        Ok(context.gs_base)
    }

    fn set_context_gs_base(context: &mut UserContext, base: u64) -> Result<(), Errno> {
        if base >= USER_END {
            return Err(Errno::EPERM);
        }
        context.gs_base = base;
        Ok(())
    }

    fn register_features() -> u64 {
        fpu::layout().map_or(X87 | SSE, Layout::features)
    }

    /// `CPUID.1:EDX`, as on Linux, whose second word has nothing that this
    /// kernel enables: neither `FSGSBASE` nor `MWAIT` from ring 3.
    fn hwcaps() -> [u64; 3] {
        // A hypervisor traps `CPUID`, so it runs once.
        static FEATURES: AtomicU32 = AtomicU32::new(0);
        let mut features = FEATURES.load(Ordering::Relaxed);
        if features == 0 {
            features = core::arch::x86_64::__cpuid(1).edx;
            FEATURES.store(features, Ordering::Relaxed);
        }
        [features.into(), 0, 0]
    }

    fn store_bypass() -> StoreBypass {
        match super::leaks::has(Leak::StoreBypass) {
            true => StoreBypass::Always,
            false => StoreBypass::Never,
        }
    }

    fn branch_guesses() -> BranchGuesses {
        super::leaks::branch_guesses()
    }

    fn guard_branches(step: Step, is_guarded: bool) {
        super::leaks::guard_branches(step, is_guarded);
    }

    fn least_signal_stack() -> u64 {
        super::signal::least_stack()
    }

    fn push_signal_frame(frame: &mut TrapFrame, delivery: &SignalDelivery) -> Result<(), Errno> {
        super::signal::push(frame, delivery)
    }

    fn pop_signal_frame(frame: &mut TrapFrame) -> Result<SignalReturn, Errno> {
        super::signal::pop(frame)
    }

    unsafe fn enter_user(frame: *const TrapFrame) -> ! {
        unsafe { x86_64_enter_user(frame) }
    }
}

/// Turns on what user code uses of the CPU, and the `syscall` instruction. Runs
/// on each CPU.
pub(super) fn init_cpu() {
    control::init_cpu();
    fpu::init_cpu();
    super::uaccess::init_cpu();
    // `syscall` loads CS from STAR[47:32] and SS from that plus 8; `sysret`
    // loads them from STAR[63:48] plus 16 and plus 8. An Intel CPU sets the
    // privilege level of both to 3. An AMD one takes that of SS from here, and
    // without it the `iretq` that ends the next interrupt faults.
    let sysret_base = u64::from(USER_DATA_SELECTOR) - 8;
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
