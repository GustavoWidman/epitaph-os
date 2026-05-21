use crate::arch::contract::exception::{self, ExceptionClassifier, ExceptionSelfTest};
use crate::exception::ExceptionKind;

use super::Arch;

const BREAKPOINT_EXCEPTION_CLASS: u8 = 0b111100;

impl ExceptionSelfTest for Arch {
    fn exception_self_test() -> ! {
        exception::run_self_test::<Self>(
            BREAKPOINT_EXCEPTION_CLASS,
            <Self as ExceptionSelfTest>::exception_self_test as *const () as usize,
        )
    }
}

impl ExceptionClassifier for Arch {
    type Code = u8;

    fn classify_exception(exception_class: Self::Code) -> ExceptionKind {
        match exception_class {
            BREAKPOINT_EXCEPTION_CLASS => ExceptionKind::Breakpoint,
            0b100000 | 0b100001 | 0b100100 | 0b100101 => ExceptionKind::PageFault,
            _ => ExceptionKind::Unknown,
        }
    }
}
