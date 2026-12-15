use core::arch::asm;

use abi::{Errno, Signal};

use super::Aarch64;
use crate::{
    arch::{contract::user, SignalDelivery, SignalReturn},
    mm::user::{Access, AddressSpace},
    process::signal,
};

const EC_SVC64: u64 = 0x15;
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
    _reserved: u64,
}

const _: () = assert!(size_of::<TrapFrame>() == 288);

impl user::TrapFrame for TrapFrame {
    fn new_user(entry: u64, stack: u64) -> Self {
        // PSTATE 0: EL0 on SP_EL0 with every interrupt unmasked.
        Self {
            pc: entry,
            sp: stack,
            ..Self::default()
        }
    }

    fn pc(&self) -> u64 {
        self.pc
    }

    fn sp(&self) -> u64 {
        self.sp
    }

    fn syscall_number(&self) -> u64 {
        self.x[8]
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

    /// `svc` is four bytes long; the number stays in `x8`.
    fn restart_syscall(&mut self) {
        self.x[0] = self.orig_x0;
        self.pc -= 4;
    }

    fn redirect_syscall(&mut self, number: u64) {
        self.x[0] = self.orig_x0;
        self.x[8] = number;
        self.pc -= 4;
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

    fn set_context_tls(context: &mut UserContext, tls: u64) {
        context.tls = tls;
    }

    fn push_signal_frame(
        frame: &mut TrapFrame,
        space: &mut AddressSpace,
        delivery: &SignalDelivery,
    ) -> Result<(), Errno> {
        super::signal::push(frame, space, delivery)
    }

    fn pop_signal_frame(
        frame: &mut TrapFrame,
        space: &mut AddressSpace,
    ) -> Result<SignalReturn, Errno> {
        super::signal::pop(frame, space)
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
    match esr >> ESR_EC_SHIFT {
        EC_SVC64 => {
            frame.orig_x0 = frame.x[0];
            crate::trap::syscall(frame)
        }
        EC_DATA_ABORT_LOWER | EC_INSTRUCTION_ABORT_LOWER if is_page_fault(esr) => {
            let access = if esr >> ESR_EC_SHIFT == EC_INSTRUCTION_ABORT_LOWER {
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
            crate::trap::user_exception(frame, Signal::SIGTRAP, signal::TRAP_BRKPT, frame.pc)
        }
        _ => crate::trap::user_exception(frame, Signal::SIGILL, signal::ILL_ILLOPC, frame.pc),
    }
}

/// Translation, access flag and permission faults at any level; the rest
/// (alignment, external aborts) are not the address space's to resolve.
fn is_page_fault(esr: u64) -> bool {
    matches!(esr & ESR_FSC_MASK, 0b00_0100..=0b00_1111)
}

#[unsafe(no_mangle)]
extern "C" fn aarch64_el0_irq_entry(frame: &mut TrapFrame) {
    crate::irq::on_interrupt_stack(super::gic::handle_irq);
    crate::trap::return_to_user(frame);
}
