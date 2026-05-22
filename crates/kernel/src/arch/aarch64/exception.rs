#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/aarch64_exception.S"));
#[cfg(all(not(test), feature = "gdbstub-exception-test"))]
core::arch::global_asm!(include_str!("../../asm/aarch64_gdbstub_exception_test.S"));

use core::arch::asm;

use crate::arch::contract::exception as contract;
use crate::exception::{ExceptionContext, ExceptionKind, ExceptionSink, SerialExceptionSink};

const UNKNOWN_REASON_EXCEPTION_CLASS: u8 = 0b000000;
const BREAKPOINT_EXCEPTION_CLASS: u8 = 0b111100;
const INSTRUCTION_ABORT_LOWER_EL_EXCEPTION_CLASS: u8 = 0b100000;
const INSTRUCTION_ABORT_CURRENT_EL_EXCEPTION_CLASS: u8 = 0b100001;
const DATA_ABORT_LOWER_EL_EXCEPTION_CLASS: u8 = 0b100100;
const DATA_ABORT_CURRENT_EL_EXCEPTION_CLASS: u8 = 0b100101;

pub struct Exceptions;

unsafe extern "C" {
    fn aarch64_exception_vectors();
    #[cfg(feature = "gdbstub-exception-test")]
    fn gdbstub_exception_test_loop() -> !;
}

impl Exceptions {
    pub fn install(self) {
        <Self as contract::Exceptions>::install(self)
    }

    pub fn classify(self, exception_class: u8) -> ExceptionKind {
        <Self as contract::Exceptions>::classify(self, exception_class)
    }
}

impl contract::Exceptions for Exceptions {
    type Code = u8;

    fn install(self) {
        unsafe {
            asm!(
                "msr VBAR_EL1, {vectors}",
                "isb",
                vectors = in(reg) aarch64_exception_vectors as *const () as usize,
                options(nostack, preserves_flags)
            );
        }
    }

    fn classify(self, exception_class: Self::Code) -> ExceptionKind {
        match exception_class {
            UNKNOWN_REASON_EXCEPTION_CLASS => ExceptionKind::UndefinedInstruction,
            BREAKPOINT_EXCEPTION_CLASS => ExceptionKind::Breakpoint,
            INSTRUCTION_ABORT_LOWER_EL_EXCEPTION_CLASS
            | INSTRUCTION_ABORT_CURRENT_EL_EXCEPTION_CLASS
            | DATA_ABORT_LOWER_EL_EXCEPTION_CLASS
            | DATA_ABORT_CURRENT_EL_EXCEPTION_CLASS => ExceptionKind::PageFault,
            _ => ExceptionKind::Unknown,
        }
    }
}

#[cfg(feature = "gdbstub-exception-test")]
pub(crate) fn run_exception_test_loop() -> ! {
    unsafe { gdbstub_exception_test_loop() }
}

#[unsafe(no_mangle)]
extern "C" fn aarch64_current_el_sync_entry(esr_el1: u64, elr_el1: u64, far_el1: u64) -> ! {
    let exception_class = (esr_el1 >> 26) as u8;
    let mut context = ExceptionContext::new(Exceptions.classify(exception_class));
    context.instruction_pointer = Some(elr_el1 as usize);
    if far_is_valid(exception_class) {
        context.faulting_address = Some(far_el1 as usize);
    }
    handle_exception(context)
}

#[unsafe(no_mangle)]
extern "C" fn aarch64_unhandled_exception_entry(
    _slot: u64,
    esr_el1: u64,
    elr_el1: u64,
    far_el1: u64,
) -> ! {
    let exception_class = (esr_el1 >> 26) as u8;
    handle_exception(ExceptionContext {
        kind: ExceptionKind::Unknown,
        faulting_address: far_is_valid(exception_class).then_some(far_el1 as usize),
        instruction_pointer: Some(elr_el1 as usize),
    })
}

fn far_is_valid(exception_class: u8) -> bool {
    matches!(
        exception_class,
        INSTRUCTION_ABORT_LOWER_EL_EXCEPTION_CLASS
            | INSTRUCTION_ABORT_CURRENT_EL_EXCEPTION_CLASS
            | DATA_ABORT_LOWER_EL_EXCEPTION_CLASS
            | DATA_ABORT_CURRENT_EL_EXCEPTION_CLASS
    )
}

fn handle_exception(mut context: ExceptionContext) -> ! {
    if context.faulting_address == Some(0) {
        context.faulting_address = None;
    }

    SerialExceptionSink::new().handle(&context)
}
