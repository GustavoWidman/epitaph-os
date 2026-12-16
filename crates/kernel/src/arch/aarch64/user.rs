use core::arch::asm;

use abi::{Errno, Signal};
use ptrace::{CallSide, RestartCode};

use super::Aarch64;
use crate::{
    arch::{contract::user, Arch, Cpu, SignalDelivery, SignalReturn},
    mm::user::Access,
    process::signal,
    profile::Interrupted,
    uaccess,
};

/// An instruction that the CPU does not know or may not run. Before Armv8.4
/// that is also what a read of an ID register gives.
const EC_UNKNOWN: u64 = 0;
const EC_SVC64: u64 = 0x15;
/// A system instruction, or a move from or to a system register.
const EC_SYSTEM: u64 = 0x18;
const EC_INSTRUCTION_ABORT_LOWER: u64 = 0x20;
const EC_PC_ALIGNMENT: u64 = 0x22;
const EC_DATA_ABORT_LOWER: u64 = 0x24;
const EC_SP_ALIGNMENT: u64 = 0x26;
const EC_FP_EXCEPTION: u64 = 0x2c;
const EC_BREAKPOINT_LOWER: u64 = 0x30;
const EC_SOFTWARE_STEP_LOWER: u64 = 0x32;
const EC_WATCHPOINT_LOWER: u64 = 0x34;
const EC_BRK: u64 = 0x3c;
const ESR_EC_SHIFT: u64 = 26;
/// Data abort: the access was a write.
const ESR_WNR: u64 = 1 << 6;
/// Data abort: a cache maintenance instruction, which counts as a read.
const ESR_CM: u64 = 1 << 8;
const ESR_FSC_MASK: u64 = 0x3f;

/// The thread has yet to run an instruction before the CPU stops it, if it
/// steps.
const PSTATE_SS: u64 = 1 << 21;

const CPACR_FPEN_NO_TRAP: u64 = 0b11 << 20;
/// EL0 may use `DC ZVA`, read `CTR_EL0`, run cache maintenance, `WFE`
/// and `WFI`.
const SCTLR_EL0_ACCESS: u64 = (1 << 14) | (1 << 15) | (1 << 16) | (1 << 18) | (1 << 26);
/// EL0 may read the virtual counter and its frequency.
const CNTKCTL_EL0VCTEN: u64 = 1 << 1;

unsafe extern "C" {
    fn aarch64_enter_user(frame: *const TrapFrame) -> !;
    fn aarch64_fpsimd_save(state: *mut UserContext);
    fn aarch64_fpsimd_restore(state: *const UserContext);
}

/// The registers of an entry from EL0, at the top of the kernel stack.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    /// The first argument of a system call, which `x0` loses to the
    /// result.
    pub orig_x0: u64,
    /// The number of the system call, or all ones for any other entry.
    pub number: u64,
}

const _: () = assert!(size_of::<TrapFrame>() == 288);

impl user::TrapFrame for TrapFrame {
    fn new_user(entry: u64, stack: u64) -> Self {
        // PSTATE 0: EL0 on SP_EL0 with every interrupt unmasked.
        Self {
            pc: entry,
            sp: stack,
            number: u64::MAX,
            ..Self::default()
        }
    }

    fn pc(&self) -> u64 {
        self.pc
    }

    fn set_pc(&mut self, pc: u64) {
        self.pc = pc;
    }

    fn sp(&self) -> u64 {
        self.sp
    }

    fn syscall_number(&self) -> u64 {
        self.number
    }

    fn set_syscall_number(&mut self, number: u64) {
        self.number = number;
    }

    fn forget_syscall(&mut self) {
        self.number = u64::MAX;
    }

    fn syscall_args(&self) -> [u64; 6] {
        [
            self.orig_x0,
            self.x[1],
            self.x[2],
            self.x[3],
            self.x[4],
            self.x[5],
        ]
    }

    fn set_syscall_args(&mut self, args: [u64; 6]) {
        self.x[..6].copy_from_slice(&args);
        self.orig_x0 = args[0];
    }

    fn set_return(&mut self, value: u64) {
        self.x[0] = value;
    }

    fn return_value(&self) -> u64 {
        self.x[0]
    }

    fn restore_return(&mut self) {
        self.x[0] = self.orig_x0;
    }

    fn set_sp(&mut self, sp: u64) {
        self.sp = sp;
    }

    /// `svc` is four bytes long; the number stays in `x8`. A debugger may
    /// have set a `pc` with no room before it.
    fn restart_syscall(&mut self) {
        self.x[0] = self.orig_x0;
        self.pc = self.pc.wrapping_sub(4);
    }

    fn redirect_syscall(&mut self, number: u64) {
        self.x[0] = self.orig_x0;
        self.x[8] = number;
        self.pc = self.pc.wrapping_sub(4);
    }

    /// `x0` keeps the first argument until the call is over.
    fn begin_call(&mut self) {
        if (self.number as i32) < 0 {
            self.x[0] = -(Errno::ENOSYS as i64) as u64;
        }
    }

    fn resume_call(&mut self) {
        self.orig_x0 = self.x[0];
    }

    fn show_side(&mut self, side: CallSide) -> u64 {
        core::mem::replace(&mut self.x[7], u64::from(side == CallSide::Exit))
    }

    fn hide_side(&mut self, held: u64) {
        self.x[7] = held;
    }

    /// Back at the call with its arguments, as if it had yet to run.
    fn show_restart(&mut self, _code: RestartCode) {
        self.restart_syscall();
    }

    fn hide_restart(&mut self, shown: Option<RestartCode>) -> Option<RestartCode> {
        if let Some(code) = shown {
            self.pc = self.pc.wrapping_add(4);
            self.x[0] = code.value();
        }
        shown
    }

    fn steps(&self) -> bool {
        self.pstate & PSTATE_SS != 0
    }

    fn set_steps(&mut self, steps: bool) {
        self.pstate &= !PSTATE_SS;
        if steps {
            self.pstate |= PSTATE_SS;
        }
    }
}

/// The FP/SIMD registers and `TPIDR_EL0`. The layout is the one
/// `aarch64_fpsimd_save` writes.
#[repr(C, align(16))]
pub struct UserContext {
    pub(super) v: [u128; 32],
    pub(super) fpsr: u64,
    pub(super) fpcr: u64,
    pub(super) tls: u64,
}

impl user::User for Aarch64 {
    type TrapFrame = TrapFrame;
    type UserContext = UserContext;

    fn new_user_context() -> UserContext {
        UserContext {
            v: [0; 32],
            fpsr: 0,
            fpcr: 0,
            tls: 0,
        }
    }

    unsafe fn save_user_context(context: *mut UserContext) {
        unsafe {
            aarch64_fpsimd_save(context);
            (*context).tls = Self::tls();
        }
    }

    unsafe fn restore_user_context(context: *const UserContext) {
        unsafe {
            aarch64_fpsimd_restore(context);
            Self::set_tls((*context).tls);
        }
    }

    fn tls() -> u64 {
        let value: u64;
        unsafe {
            asm!("mrs {}, tpidr_el0", out(reg) value, options(nomem, nostack, preserves_flags))
        };
        value
    }

    fn set_tls(value: u64) {
        unsafe {
            asm!("msr tpidr_el0, {}", in(reg) value, options(nomem, nostack, preserves_flags))
        };
    }

    fn context_tls(context: &UserContext) -> u64 {
        context.tls
    }

    fn set_context_tls(context: &mut UserContext, tls: u64) {
        context.tls = tls;
    }

    fn register_features() -> u64 {
        0
    }

    fn least_signal_stack() -> u64 {
        abi::Personality::LinuxAarch64.min_sigstksz() as u64
    }

    fn push_signal_frame(frame: &mut TrapFrame, delivery: &SignalDelivery) -> Result<(), Errno> {
        super::signal::push(frame, delivery)
    }

    fn pop_signal_frame(frame: &mut TrapFrame) -> Result<SignalReturn, Errno> {
        super::signal::pop(frame)
    }

    unsafe fn enter_user(frame: *const TrapFrame) -> ! {
        unsafe { aarch64_enter_user(frame) }
    }
}

/// Lets EL0 and EL1 use the FP/SIMD registers without trapping and gives
/// EL0 what Linux gives it. Runs on each CPU.
pub(super) fn init_cpu() {
    unsafe {
        asm!(
            "mrs {tmp}, cpacr_el1",
            "orr {tmp}, {tmp}, {fpen}",
            "msr cpacr_el1, {tmp}",
            "mrs {tmp}, sctlr_el1",
            "orr {tmp}, {tmp}, {sctlr}",
            "msr sctlr_el1, {tmp}",
            "mrs {tmp}, cntkctl_el1",
            "orr {tmp}, {tmp}, {cntkctl}",
            "msr cntkctl_el1, {tmp}",
            "isb",
            tmp = out(reg) _,
            fpen = in(reg) CPACR_FPEN_NO_TRAP,
            sctlr = in(reg) SCTLR_EL0_ACCESS,
            cntkctl = in(reg) CNTKCTL_EL0VCTEN,
            options(nostack, preserves_flags)
        );
    }
    super::uaccess::init_cpu();
    super::debug::init_cpu();
}

#[unsafe(no_mangle)]
extern "C" fn aarch64_el0_sync_entry(frame: &mut TrapFrame) {
    let (esr, far): (u64, u64);
    unsafe {
        asm!(
            "mrs {}, esr_el1",
            "mrs {}, far_el1",
            out(reg) esr,
            out(reg) far,
            options(nomem, nostack, preserves_flags)
        )
    };
    let class = esr >> ESR_EC_SHIFT;
    if class != EC_SVC64 {
        frame.number = u64::MAX;
    }
    match class {
        EC_SVC64 => {
            frame.orig_x0 = frame.x[0];
            frame.number = frame.x[8];
            crate::trap::syscall(frame)
        }
        EC_SYSTEM if read_id(frame, RegisterRead::of_syndrome(esr)) => {
            crate::trap::return_to_user(frame)
        }
        EC_UNKNOWN => {
            Aarch64::cpu().enable_interrupts();
            let instruction = uaccess::read(frame.pc).ok();
            match read_id(frame, instruction.and_then(RegisterRead::of_instruction)) {
                true => crate::trap::return_to_user(frame),
                false => {
                    let code = signal::ILL_ILLOPC;
                    crate::trap::user_exception(frame, Signal::SIGILL, code, frame.pc)
                }
            }
        }
        EC_DATA_ABORT_LOWER | EC_INSTRUCTION_ABORT_LOWER if is_page_fault(esr) => {
            let access = if class == EC_INSTRUCTION_ABORT_LOWER {
                Access::Execute
            } else if esr & ESR_WNR != 0 && esr & ESR_CM == 0 {
                Access::Write
            } else {
                Access::Read
            };
            crate::trap::user_page_fault(frame, far, access)
        }
        EC_DATA_ABORT_LOWER | EC_INSTRUCTION_ABORT_LOWER | EC_PC_ALIGNMENT | EC_SP_ALIGNMENT => {
            crate::trap::user_exception(frame, Signal::SIGBUS, signal::BUS_ADRALN, far)
        }
        EC_FP_EXCEPTION => {
            crate::trap::user_exception(frame, Signal::SIGFPE, signal::FPE_FLTINV, frame.pc)
        }
        EC_BREAKPOINT_LOWER | EC_SOFTWARE_STEP_LOWER | EC_WATCHPOINT_LOWER | EC_BRK => {
            let (code, address) = match class {
                EC_BREAKPOINT_LOWER => (signal::TRAP_HWBKPT, frame.pc),
                EC_WATCHPOINT_LOWER => (signal::TRAP_HWBKPT, far),
                EC_SOFTWARE_STEP_LOWER => (signal::TRAP_TRACE, frame.pc),
                _ => (signal::TRAP_BRKPT, frame.pc),
            };
            crate::trap::user_exception(frame, Signal::SIGTRAP, code, address)
        }
        _ => crate::trap::user_exception(frame, Signal::SIGILL, signal::ILL_ILLOPC, frame.pc),
    }
}

/// A move from a system register to a general one.
struct RegisterRead {
    /// Op0, Op1, CRn, CRm and Op2, which name the register.
    from: (u32, u32, u32, u32, u32),
    /// The general register, 31 for the one that is always zero.
    to: usize,
}

impl RegisterRead {
    /// What the syndrome of a trapped system instruction says, if that is
    /// such a move.
    fn of_syndrome(esr: u64) -> Option<RegisterRead> {
        let field = |shift: u32, bits: u32| (esr >> shift) as u32 & ((1 << bits) - 1);
        (field(0, 1) == 1).then(|| RegisterRead {
            from: (
                field(20, 2),
                field(14, 3),
                field(10, 4),
                field(1, 4),
                field(17, 3),
            ),
            to: field(5, 5) as usize,
        })
    }

    fn of_instruction(instruction: u32) -> Option<RegisterRead> {
        let field = |shift: u32, bits: u32| instruction >> shift & ((1 << bits) - 1);
        (field(20, 12) == 0xd53).then(|| RegisterRead {
            from: (
                2 + field(19, 1),
                field(16, 3),
                field(12, 4),
                field(8, 4),
                field(5, 3),
            ),
            to: field(0, 5) as usize,
        })
    }
}

/// Reads an ID register for the program and takes it past the instruction,
/// if `read` is of one. `HWCAP_CPUID` promises that, and glibc and Go's
/// runtime rely on it.
///
/// It sees the features that need nothing from the kernel, and zero, for
/// absent, in every other field and register.
fn read_id(frame: &mut TrapFrame, read: Option<RegisterRead>) -> bool {
    /// The fields of `ID_AA64PFR0_EL1` that show: FP, AdvSIMD and DIT; and
    /// those that say that EL0 and EL1 run 64-bit code only.
    const PFR0_SHOWN: u64 = 0xf << 16 | 0xf << 20 | 0xf << 48;
    const PFR0_FIXED: u64 = 0x11;
    /// Those of `ID_AA64ISAR1_EL1`: JSCVT, FCMA, LRCPC, FRINTTS, SB, BF16,
    /// DGH and I8MM. Pointer authentication would need keys.
    const ISAR1_SHOWN: u64 = 0xfff << 12 | 0xff << 32 | 0xfff << 44;

    macro_rules! read {
        ($name:literal) => {{
            let value: u64;
            // SAFETY: reading an ID register has no effect.
            unsafe {
                asm!(
                    concat!("mrs {}, ", $name),
                    out(reg) value,
                    options(nomem, nostack, preserves_flags)
                )
            };
            value
        }};
    }
    let Some(RegisterRead {
        from: (3, 0, 0, crm, op2),
        to,
    }) = read
    else {
        return false;
    };
    let value = match (crm, op2) {
        (0, 0) => read!("midr_el1"),
        // The number of a processor is the kernel's to know.
        (0, 5) => 1 << 31,
        (0, 6) => 0,
        (4, 0) => read!("id_aa64pfr0_el1") & PFR0_SHOWN | PFR0_FIXED,
        (6, 0) => read!("id_aa64isar0_el1"),
        (6, 1) => read!("id_aa64isar1_el1") & ISAR1_SHOWN,
        (2..=7, _) => 0,
        _ => return false,
    };
    if let Some(register) = frame.x.get_mut(to) {
        *register = value;
    }
    frame.pc += 4;
    // A thread that steps has made its step.
    frame.pstate &= !PSTATE_SS;
    true
}

/// Translation, access flag and permission faults at any level; the rest
/// (alignment, external aborts) are not the address space's to resolve.
fn is_page_fault(esr: u64) -> bool {
    matches!(esr & ESR_FSC_MASK, 0b00_0100..=0b00_1111)
}

#[unsafe(no_mangle)]
extern "C" fn aarch64_el0_irq_entry(frame: &mut TrapFrame) {
    frame.number = u64::MAX;
    crate::irq::on_interrupt_stack(&Interrupted::User, || super::gic::handle_irq(true));
    crate::trap::return_to_user(frame);
}
