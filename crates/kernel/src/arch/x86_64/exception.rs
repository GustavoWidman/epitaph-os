#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_exception.asm"));
#[cfg(all(not(test), feature = "gdbstub-breakpoint-test"))]
core::arch::global_asm!(include_str!("../../asm/x86_64_gdbstub_breakpoint_test.asm"));

use crate::arch::contract::exception::ExceptionClassifier;
use crate::exception::{ExceptionContext, ExceptionKind, ExceptionSink};

use super::idt::{self, IdtEntry, InterruptFrame, SavedRegisters, SyncUnsafeCell};
use super::Arch;

const BREAKPOINT_VECTOR: u8 = 3;
const INTERRUPT_GATE_ATTRIBUTES: u8 = 0x8e;

unsafe extern "C" {
    fn breakpoint_stub();
    #[cfg(feature = "gdbstub-breakpoint-test")]
    fn gdbstub_breakpoint_test_loop() -> !;
}

static IDT: SyncUnsafeCell<[IdtEntry; 256]> =
    SyncUnsafeCell(core::cell::UnsafeCell::new([IdtEntry::missing(); 256]));

impl ExceptionClassifier for Arch {
    type Code = u8;

    fn classify_exception(vector: Self::Code) -> ExceptionKind {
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

pub(super) fn install() {
    let idt = unsafe { &mut *IDT.0.get() };
    idt[usize::from(BREAKPOINT_VECTOR)] = IdtEntry::new(
        breakpoint_stub as *const () as usize,
        idt::code_segment_selector(),
        INTERRUPT_GATE_ATTRIBUTES,
    );
    idt::load(idt);
}

#[cfg(feature = "gdbstub-breakpoint-test")]
pub(crate) fn run_breakpoint_test_loop() -> ! {
    unsafe { gdbstub_breakpoint_test_loop() }
}

#[unsafe(no_mangle)]
extern "C" fn breakpoint_entry(_registers: *mut SavedRegisters, frame: *mut InterruptFrame) {
    let frame = unsafe { &mut *frame };
    let sink = crate::exception::serial_exception_sink();
    let mut context = ExceptionContext::new(ExceptionKind::Breakpoint);
    context.instruction_pointer = Some(frame.rip.saturating_sub(1) as usize);
    sink.handle(&context)
}
