#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/aarch64_exception.S"));
#[cfg(all(not(test), feature = "probe"))]
core::arch::global_asm!(include_str!("../../asm/aarch64_gdbstub_exception_test.S"));

use core::arch::asm;

use super::uaccess::{self, KernelFrame};
use crate::arch::{contract::exception as contract, Arch};
use crate::exception::{
    write_u64_hex, ExceptionContext, ExceptionKind, RawExceptionMetadata, SerialExceptionSink,
};

const UNKNOWN_REASON_EXCEPTION_CLASS: u8 = 0b000000;
const BREAKPOINT_EXCEPTION_CLASS: u8 = 0b111100;
const INSTRUCTION_ABORT_LOWER_EL_EXCEPTION_CLASS: u8 = 0b100000;
const INSTRUCTION_ABORT_CURRENT_EL_EXCEPTION_CLASS: u8 = 0b100001;
const DATA_ABORT_LOWER_EL_EXCEPTION_CLASS: u8 = 0b100100;
const DATA_ABORT_CURRENT_EL_EXCEPTION_CLASS: u8 = 0b100101;
const ESR_EXCEPTION_CLASS_SHIFT: u64 = 26;
const ESR_EXCEPTION_CLASS_MASK: u64 = 0x3f;
const ESR_ISS_MASK: u64 = 0x01ff_ffff;

pub struct Exceptions;

struct Aarch64ExceptionMetadata {
    esr_el1: u64,
}

impl RawExceptionMetadata for Aarch64ExceptionMetadata {
    fn write_raw(&self) {
        crate::arch::CurrentArch::serial().write_str(" aarch64_esr_el1=0x");
        write_u64_hex(self.esr_el1, 16);
        crate::arch::CurrentArch::serial().write_str(" aarch64_ec=0x");
        write_u64_hex(u64::from(self.exception_class()), 2);
        crate::arch::CurrentArch::serial().write_str(" aarch64_iss=0x");
        write_u64_hex(self.iss(), 7);
    }
}

impl Aarch64ExceptionMetadata {
    const fn exception_class(&self) -> u8 {
        ((self.esr_el1 >> ESR_EXCEPTION_CLASS_SHIFT) & ESR_EXCEPTION_CLASS_MASK) as u8
    }

    const fn iss(&self) -> u64 {
        self.esr_el1 & ESR_ISS_MASK
    }
}

unsafe extern "C" {
    fn aarch64_exception_vectors();
    #[cfg(feature = "probe")]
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

#[cfg(feature = "probe")]
pub(crate) fn run_probe_loop() -> ! {
    unsafe { gdbstub_exception_test_loop() }
}

/// A synchronous exception at EL1: a data abort inside a user-access
/// routine resumes at its fixup, and anything else is fatal.
#[unsafe(no_mangle)]
extern "C" fn aarch64_kernel_sync_entry(frame: &mut KernelFrame) {
    let (metadata, far) = read_syndrome();
    let class = metadata.exception_class();
    if class == DATA_ABORT_CURRENT_EL_EXCEPTION_CLASS && uaccess::fixup(frame, far) {
        return;
    }
    // The frame sits right below what the stack held.
    let stack_pointer = (&raw const *frame).addr() + size_of::<KernelFrame>();
    let context = ExceptionContext {
        kind: Exceptions.classify(class),
        faulting_address: far_is_valid(class).then_some(far as usize),
        instruction_pointer: Some(frame.elr as usize),
        stack_pointer: Some(stack_pointer),
        link_register: Some(frame.lr as usize),
    };
    handle_exception(context, metadata)
}

/// A synchronous exception at EL1 whose stack has no room for a frame,
/// taken on the overflow stack. `sp` and `link` are the interrupted code's.
#[unsafe(no_mangle)]
extern "C" fn aarch64_stack_overflow_entry(sp: usize, link: usize, elr: usize) -> ! {
    let (metadata, far) = read_syndrome();
    let context = ExceptionContext {
        kind: ExceptionKind::StackOverflow,
        faulting_address: Some(far as usize),
        instruction_pointer: Some(elr),
        stack_pointer: Some(sp),
        link_register: Some(link),
    };
    handle_exception(context, metadata)
}

/// What the last synchronous exception was, and its address.
fn read_syndrome() -> (Aarch64ExceptionMetadata, u64) {
    let (esr_el1, far): (u64, u64);
    unsafe {
        asm!(
            "mrs {}, esr_el1",
            "mrs {}, far_el1",
            out(reg) esr_el1,
            out(reg) far,
            options(nomem, nostack, preserves_flags)
        )
    };
    (Aarch64ExceptionMetadata { esr_el1 }, far)
}

#[unsafe(no_mangle)]
extern "C" fn aarch64_current_el_sync_entry(esr_el1: u64, elr_el1: u64, far_el1: u64) -> ! {
    let metadata = Aarch64ExceptionMetadata { esr_el1 };
    let exception_class = metadata.exception_class();
    let mut context = ExceptionContext::new(Exceptions.classify(exception_class));
    context.instruction_pointer = Some(elr_el1 as usize);
    if far_is_valid(exception_class) {
        context.faulting_address = Some(far_el1 as usize);
    }
    handle_exception(context, metadata)
}

#[unsafe(no_mangle)]
extern "C" fn aarch64_unhandled_exception_entry(
    _slot: u64,
    esr_el1: u64,
    elr_el1: u64,
    far_el1: u64,
) -> ! {
    let metadata = Aarch64ExceptionMetadata { esr_el1 };
    let exception_class = metadata.exception_class();
    handle_exception(
        ExceptionContext {
            kind: ExceptionKind::Unknown,
            faulting_address: far_is_valid(exception_class).then_some(far_el1 as usize),
            instruction_pointer: Some(elr_el1 as usize),
            stack_pointer: None,
            link_register: None,
        },
        metadata,
    )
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

fn handle_exception(context: ExceptionContext, metadata: impl RawExceptionMetadata) -> ! {
    SerialExceptionSink::new().handle_with_metadata(&context, &metadata)
}
