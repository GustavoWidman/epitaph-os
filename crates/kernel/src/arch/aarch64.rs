use epitaph_boot::BootInfo;

use crate::exception::{ExceptionContext, ExceptionKind, ExceptionSink};
use crate::kernel_main;

#[unsafe(no_mangle)]
pub extern "C" fn arch_entry(boot_info: *const BootInfo) -> ! {
    kernel_main(boot_info)
}

pub fn exception_self_test() -> ! {
    let sink = crate::exception::serial_exception_sink();
    let mut context = ExceptionContext::new(classify_exception_class(0b111100));
    context.instruction_pointer = Some(exception_self_test as *const () as usize);
    sink.handle(&context)
}

pub fn classify_exception_class(exception_class: u8) -> ExceptionKind {
    match exception_class {
        0b111100 => ExceptionKind::Breakpoint,
        0b100000 | 0b100001 | 0b100100 | 0b100101 => ExceptionKind::PageFault,
        _ => ExceptionKind::Unknown,
    }
}

pub fn halt() -> ! {
    loop {
        unsafe {
            core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
        }
    }
}
