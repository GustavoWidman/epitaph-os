use epitaph_boot::BootInfo;

use crate::exception::{ExceptionContext, ExceptionKind, ExceptionSink};
use crate::kernel_main;

#[unsafe(no_mangle)]
pub extern "C" fn arch_entry(boot_info: *const BootInfo) -> ! {
    kernel_main(boot_info)
}

pub fn exception_self_test() -> ! {
    let sink = crate::exception::serial_exception_sink();
    let mut context = ExceptionContext::new(classify_exception_vector(3));
    context.instruction_pointer = Some(exception_self_test as *const () as usize);
    sink.handle(&context)
}

pub fn classify_exception_vector(vector: u8) -> ExceptionKind {
    match vector {
        3 => ExceptionKind::Breakpoint,
        14 => ExceptionKind::PageFault,
        6 => ExceptionKind::UndefinedInstruction,
        13 => ExceptionKind::GeneralProtection,
        8 => ExceptionKind::DoubleFault,
        _ => ExceptionKind::Unknown,
    }
}

pub fn halt() -> ! {
    loop {
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}
