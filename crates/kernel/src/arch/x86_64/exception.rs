#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_exception.asm"));
#[cfg(all(not(test), feature = "gdbstub-breakpoint-test"))]
core::arch::global_asm!(include_str!("../../asm/x86_64_gdbstub_breakpoint_test.asm"));

use crate::arch::contract::exception as contract;
use crate::exception::{ExceptionContext, ExceptionKind, ExceptionSink, SerialExceptionSink};

use super::idt::{self, IdtEntry, InterruptFrame, SavedRegisters, SyncUnsafeCell};

const BREAKPOINT_VECTOR: u8 = 3;
const INTERRUPT_GATE_ATTRIBUTES: u8 = 0x8e;

pub struct Exceptions;

unsafe extern "C" {
    fn breakpoint_stub();
    #[cfg(feature = "gdbstub-breakpoint-test")]
    fn gdbstub_breakpoint_test_loop() -> !;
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
            breakpoint_stub as *const () as usize,
            idt::code_segment_selector(),
            INTERRUPT_GATE_ATTRIBUTES,
        );
        idt::load(idt);
    }

    fn classify(self, vector: Self::Code) -> ExceptionKind {
        match vector {
            BREAKPOINT_VECTOR => ExceptionKind::Breakpoint,
            14 => ExceptionKind::PageFault,
            6 => ExceptionKind::UndefinedInstruction,
            13 => ExceptionKind::GeneralProtection,
            8 => ExceptionKind::DoubleFault,
            _ => ExceptionKind::Unknown,
        }
    }
}

#[cfg(feature = "gdbstub-breakpoint-test")]
pub(crate) fn run_breakpoint_test_loop() -> ! {
    unsafe { gdbstub_breakpoint_test_loop() }
}

#[unsafe(no_mangle)]
extern "C" fn breakpoint_entry(_registers: *mut SavedRegisters, frame: *mut InterruptFrame) {
    let frame = unsafe { &mut *frame };
    let mut context = ExceptionContext::new(ExceptionKind::Breakpoint);
    context.instruction_pointer = Some(frame.rip.saturating_sub(1) as usize);
    SerialExceptionSink::new().handle(&context)
}
