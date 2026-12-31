use core::arch::asm;

use abi::{Errno, Signal};
use ptrace::{CallSide, RestartCode};

use super::Aarch64;
use crate::{
    arch::{contract::user, Arch, Cpu, SignalDelivery, SignalReturn, StoreBypass},
    mm::{user::Access, USER_END},
    process::signal,
    profile::Interrupted,
    uaccess,
};

/// `SSBS`: loads may run ahead of earlier stores with unknown addresses. A CPU
/// that does not have it ignores it.
const PSTATE_SSBS: u64 = 1 << 12;

/// An instruction that the CPU does not know or may not run. Before Armv8.4
/// that is also what a read of an ID register gives.
const EC_UNKNOWN: u64 = 0;
/// `WFI`, `WFE`, or one of them with a timeout.
const EC_WAIT: u64 = 0x01;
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
/// The instruction has 32 bits.
const ESR_IL: u64 = 1 << 25;
/// Data abort: the access was a write.
const ESR_WNR: u64 = 1 << 6;
/// Data abort: a cache maintenance instruction, which counts as a read.
const ESR_CM: u64 = 1 << 8;
const ESR_FSC_MASK: u64 = 0x3f;
/// Wait: it was `WFE` or `WFET`, for an event.
const ESR_WAIT_EVENT: u64 = 1 << 0;
/// There is no table at the first level.
const ESR_FSC_TRANSLATION: u64 = 0b00_0100;
/// Floating-point exception: the bits below say which one it was.
const ESR_TFV: u64 = 1 << 23;

/// The thread has yet to run an instruction before the CPU stops it, if it
/// steps.
const PSTATE_SS: u64 = 1 << 21;
/// `BTYPE`: the branch that led to the instruction, which may allow only some.
const PSTATE_BTYPE: u64 = 0b11 << 10;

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
    /// What the CPU said of the last fault of the thread. An entry leaves it.
    pub syndrome: u64,
    /// The address of that fault, with what the program had in the top byte.
    pub fault_address: u64,
}

const _: () = assert!(size_of::<TrapFrame>() == 304);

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

    /// The general ones, the stack pointer and the program counter.
    const SAMPLED: u64 = (1 << 33) - 1;

    fn sampled(&self, number: u32) -> u64 {
        match number {
            31 => self.sp,
            32 => self.pc,
            number => self.x.get(number as usize).copied().unwrap_or(0),
        }
    }

    fn frame_pointer(&self) -> u64 {
        self.x[29]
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

    fn set_store_bypass(&mut self, allowed: bool) {
        self.pstate &= !PSTATE_SSBS;
        if allowed {
            self.pstate |= PSTATE_SSBS;
        }
    }
}

/// The FP/SIMD registers and `TPIDR_EL0`. The layout is the one
/// `aarch64_fpsimd_save` writes.
#[repr(C, align(16))]
#[derive(Clone)]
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

    fn copy_user_context(context: &UserContext) -> Result<UserContext, Errno> {
        Ok(context.clone())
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

    #[cfg(debug_assertions)]
    fn has_user_context(context: &UserContext) -> bool {
        let mut there = Self::new_user_context();
        // SAFETY: it is a local, which nothing else touches.
        unsafe { Self::save_user_context(&mut there) };
        there.v == context.v
            && there.fpsr == context.fpsr
            && there.fpcr == context.fpcr
            && there.tls == context.tls
    }

    fn takes_tls(_tls: u64) -> bool {
        true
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

    fn hwcaps() -> [u64; 3] {
        super::features::hwcaps()
    }

    fn store_bypass() -> StoreBypass {
        super::features::store_bypass()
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
    let (tagged, far) = (far, without_tag(far));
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
        // `WFI` and `WFIT`. Interrupts are the kernel's, so there is none to
        // wait for, and a CPU may always end such a wait at once.
        EC_WAIT if esr & ESR_WAIT_EVENT == 0 => {
            step_past(frame);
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
            frame.syndrome = shown_syndrome(esr, far);
            frame.fault_address = tagged;
            crate::trap::user_page_fault(frame, far, access)
        }
        EC_DATA_ABORT_LOWER | EC_INSTRUCTION_ABORT_LOWER | EC_PC_ALIGNMENT | EC_SP_ALIGNMENT => {
            frame.syndrome = esr;
            // The CPU gives no address for the stack pointer.
            let address = match class {
                EC_SP_ALIGNMENT => frame.sp,
                _ => far,
            };
            frame.fault_address = match class {
                EC_SP_ALIGNMENT => address,
                _ => tagged,
            };
            crate::trap::user_exception(frame, Signal::SIGBUS, signal::BUS_ADRALN, address)
        }
        EC_FP_EXCEPTION => {
            crate::trap::user_exception(frame, Signal::SIGFPE, float_code(esr), frame.pc)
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

/// An address of a program without what it keeps in the top byte, which the CPU
/// ignores. One in the upper half stays there.
pub(super) fn without_tag(address: u64) -> u64 {
    ((address << 8) as i64 >> 8) as u64
}

/// The syndrome of a page fault as a signal frame shows it. What the kernel has
/// at an address of its own is not for programs to know, so there every fault
/// looks the same, as on Linux.
fn shown_syndrome(esr: u64, address: u64) -> u64 {
    if address < USER_END {
        return esr;
    }
    let class = esr >> ESR_EC_SHIFT;
    let kept = match class {
        EC_DATA_ABORT_LOWER => ESR_IL | ESR_CM | ESR_WNR,
        _ => ESR_IL,
    };
    class << ESR_EC_SHIFT | esr & kept | ESR_FSC_TRANSLATION
}

/// The `si_code` of a floating-point exception.
fn float_code(esr: u64) -> i32 {
    let codes = [
        signal::FPE_FLTINV,
        signal::FPE_FLTDIV,
        signal::FPE_FLTOVF,
        signal::FPE_FLTUND,
        signal::FPE_FLTRES,
    ];
    (0..)
        .zip(codes)
        .find(|(bit, _)| esr & ESR_TFV != 0 && esr >> bit & 1 != 0)
        .map_or(signal::FPE_FLTUNK, |(_, code)| code)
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
/// runtime rely on it. `CTR_EL0` traps only where programs are not to see it
/// as it is.
fn read_id(frame: &mut TrapFrame, read: Option<RegisterRead>) -> bool {
    let Some(RegisterRead { from, to }) = read else {
        return false;
    };
    let value = match from {
        (3, 0, 0, crm, op2) => super::features::read_id(crm, op2),
        (3, 3, 0, 0, 1) => Some(super::control::cache_type()),
        _ => None,
    };
    let Some(value) = value else {
        return false;
    };
    if let Some(register) = frame.x.get_mut(to) {
        *register = value;
    }
    step_past(frame);
    true
}

/// Takes the program past an instruction that the kernel carried out for it.
/// A thread that steps has made its step.
fn step_past(frame: &mut TrapFrame) {
    frame.pc += 4;
    frame.pstate &= !(PSTATE_SS | PSTATE_BTYPE);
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
