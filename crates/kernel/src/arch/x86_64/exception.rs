#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_exception.asm"));
#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_interrupt.asm"));
#[cfg(all(not(test), feature = "probe"))]
core::arch::global_asm!(include_str!("../../asm/x86_64_gdbstub_exception_test.asm"));

use crate::arch::{contract::exception as contract, Arch};
use crate::exception::{
    write_u64_hex, ExceptionContext, ExceptionKind, RawExceptionMetadata, SerialExceptionSink,
};

use super::{
    gdt,
    idt::{self, IdtEntry, InterruptFrame, SavedRegisters, SyncUnsafeCell},
};

const NMI_VECTOR: u8 = 2;
const BREAKPOINT_VECTOR: u8 = 3;
const INVALID_OPCODE_VECTOR: u8 = 6;
const DOUBLE_FAULT_VECTOR: u8 = 8;
const GENERAL_PROTECTION_VECTOR: u8 = 13;
const PAGE_FAULT_VECTOR: u8 = 14;
const FIRST_IRQ_VECTOR: usize = 32;
const IRQ_STUB_SIZE: usize = 16;
const INTERRUPT_GATE_ATTRIBUTES: u8 = 0x8e;

pub struct Exceptions;

struct X86ExceptionMetadata {
    vector: u8,
    error_code: Option<u64>,
}

impl RawExceptionMetadata for X86ExceptionMetadata {
    fn write_raw(&self) {
        crate::arch::CurrentArch::serial().write_str(" x86_vector=0x");
        write_u64_hex(u64::from(self.vector), 2);
        if let Some(error_code) = self.error_code {
            crate::arch::CurrentArch::serial().write_str(" x86_error_code=0x");
            write_u64_hex(error_code, 16);
        }
    }
}

unsafe extern "C" {
    fn exception_stub_nmi();
    fn exception_stub_breakpoint();
    fn exception_stub_invalid_opcode();
    fn exception_stub_double_fault();
    fn exception_stub_general_protection();
    fn exception_stub_page_fault();
    fn x86_64_irq_stubs();
    #[cfg(feature = "probe")]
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
        gdt::load_early();
        let idt = unsafe { &mut *IDT.0.get() };
        let stubs: [(u8, unsafe extern "C" fn()); 6] = [
            (NMI_VECTOR, exception_stub_nmi),
            (BREAKPOINT_VECTOR, exception_stub_breakpoint),
            (INVALID_OPCODE_VECTOR, exception_stub_invalid_opcode),
            (DOUBLE_FAULT_VECTOR, exception_stub_double_fault),
            (GENERAL_PROTECTION_VECTOR, exception_stub_general_protection),
            (PAGE_FAULT_VECTOR, exception_stub_page_fault),
        ];
        for (vector, stub) in stubs {
            idt[usize::from(vector)] = IdtEntry::new(
                stub as *const () as usize,
                gdt::KERNEL_CODE_SELECTOR,
                INTERRUPT_GATE_ATTRIBUTES,
            );
        }
        for (index, entry) in idt[FIRST_IRQ_VECTOR..].iter_mut().enumerate() {
            *entry = IdtEntry::new(
                x86_64_irq_stubs as *const () as usize + index * IRQ_STUB_SIZE,
                gdt::KERNEL_CODE_SELECTOR,
                INTERRUPT_GATE_ATTRIBUTES,
            );
        }
        idt::load(idt);
    }

    fn classify(self, vector: Self::Code) -> ExceptionKind {
        match vector {
            BREAKPOINT_VECTOR => ExceptionKind::Breakpoint,
            PAGE_FAULT_VECTOR => ExceptionKind::PageFault,
            INVALID_OPCODE_VECTOR => ExceptionKind::UndefinedInstruction,
            GENERAL_PROTECTION_VECTOR => ExceptionKind::GeneralProtection,
            DOUBLE_FAULT_VECTOR => ExceptionKind::DoubleFault,
            _ => ExceptionKind::Unknown,
        }
    }
}

/// Moves double faults and NMIs onto their own stacks, once this CPU's
/// TSS is loaded.
pub(super) fn use_interrupt_stacks() {
    let idt = unsafe { &mut *IDT.0.get() };
    idt[usize::from(DOUBLE_FAULT_VECTOR)].set_ist(gdt::DOUBLE_FAULT_IST);
    idt[usize::from(NMI_VECTOR)].set_ist(gdt::NMI_IST);
}

#[cfg(feature = "probe")]
pub(crate) fn run_probe_loop() -> ! {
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
        DOUBLE_FAULT_VECTOR | GENERAL_PROTECTION_VECTOR | PAGE_FAULT_VECTOR => Some(error_code),
        _ => None,
    }
}
