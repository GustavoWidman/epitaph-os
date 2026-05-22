#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_exception.asm"));
#[cfg(all(not(test), feature = "gdbstub-exception-test"))]
core::arch::global_asm!(include_str!("../../asm/x86_64_gdbstub_exception_test.asm"));

use crate::arch::contract::exception as contract;
use crate::exception::{
    write_u64_hex, ExceptionContext, ExceptionKind, RawExceptionMetadata, SerialExceptionSink,
};

use super::idt::{self, IdtEntry, InterruptFrame, SavedRegisters, SyncUnsafeCell};

const BREAKPOINT_VECTOR: u8 = 3;
const INVALID_OPCODE_VECTOR: u8 = 6;
const PAGE_FAULT_VECTOR: u8 = 14;
const INTERRUPT_GATE_ATTRIBUTES: u8 = 0x8e;

pub struct Exceptions;

struct X86ExceptionMetadata {
    vector: u8,
    error_code: Option<u64>,
}

impl RawExceptionMetadata for X86ExceptionMetadata {
    fn write_raw(&self) {
        crate::arch::Arch::serial().write_str(" x86_vector=0x");
        write_u64_hex(u64::from(self.vector), 2);
        if let Some(error_code) = self.error_code {
            crate::arch::Arch::serial().write_str(" x86_error_code=0x");
            write_u64_hex(error_code, 16);
        }
    }
}

unsafe extern "C" {
    fn exception_stub_breakpoint();
    fn exception_stub_invalid_opcode();
    fn exception_stub_page_fault();
    #[cfg(feature = "gdbstub-exception-test")]
    fn gdbstub_exception_test_loop() -> !;
}

static IDT: SyncUnsafeCell<[IdtEntry; 256]> =
    SyncUnsafeCell(core::cell::UnsafeCell::new([IdtEntry::missing(); 256]));

impl Exceptions {
    pub fn install(self) {
        <Self as contract::Exceptions>::install(self)
    }

    pub fn classify(self, vector: u8) -> ExceptionKind {
        <Self as contract::Exceptions>::classify(self, vector)
    }
}

impl contract::Exceptions for Exceptions {
    type Code = u8;

    fn install(self) {
        let idt = unsafe { &mut *IDT.0.get() };
        idt[usize::from(BREAKPOINT_VECTOR)] = IdtEntry::new(
            exception_stub_breakpoint as *const () as usize,
            idt::code_segment_selector(),
            INTERRUPT_GATE_ATTRIBUTES,
        );
        idt[usize::from(INVALID_OPCODE_VECTOR)] = IdtEntry::new(
            exception_stub_invalid_opcode as *const () as usize,
            idt::code_segment_selector(),
            INTERRUPT_GATE_ATTRIBUTES,
        );
        idt[usize::from(PAGE_FAULT_VECTOR)] = IdtEntry::new(
            exception_stub_page_fault as *const () as usize,
            idt::code_segment_selector(),
            INTERRUPT_GATE_ATTRIBUTES,
        );
        idt::load(idt);
    }

    fn classify(self, vector: Self::Code) -> ExceptionKind {
        match vector {
            BREAKPOINT_VECTOR => ExceptionKind::Breakpoint,
            PAGE_FAULT_VECTOR => ExceptionKind::PageFault,
            INVALID_OPCODE_VECTOR => ExceptionKind::UndefinedInstruction,
            13 => ExceptionKind::GeneralProtection,
            8 => ExceptionKind::DoubleFault,
            _ => ExceptionKind::Unknown,
        }
    }
}

#[cfg(feature = "gdbstub-exception-test")]
pub(crate) fn run_exception_test_loop() -> ! {
    unsafe { gdbstub_exception_test_loop() }
}

#[unsafe(no_mangle)]
extern "C" fn x86_64_exception_entry(
    vector: u64,
    _registers: *mut SavedRegisters,
    frame: *mut InterruptFrame,
    error_code: u64,
) {
    let frame = unsafe { &mut *frame };
    let vector = vector as u8;
    let mut context = ExceptionContext::new(Exceptions.classify(vector));
    if vector == PAGE_FAULT_VECTOR {
        context.faulting_address = Some(read_cr2() as usize);
    }
    context.instruction_pointer = Some(adjusted_instruction_pointer(vector, frame.rip) as usize);
    let metadata = X86ExceptionMetadata {
        vector,
        error_code: error_code_for_vector(vector, error_code),
    };
    SerialExceptionSink::new().handle_with_metadata(&context, &metadata)
}

fn read_cr2() -> u64 {
    let cr2: u64;
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    cr2
}

fn adjusted_instruction_pointer(vector: u8, instruction_pointer: u64) -> u64 {
    match vector {
        BREAKPOINT_VECTOR => instruction_pointer.saturating_sub(1),
        _ => instruction_pointer,
    }
}

fn error_code_for_vector(vector: u8, error_code: u64) -> Option<u64> {
    match vector {
        PAGE_FAULT_VECTOR => Some(error_code),
        _ => None,
    }
}
