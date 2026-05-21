use crate::arch::contract::exception::{self, ExceptionClassifier, ExceptionSelfTest};
use crate::exception::ExceptionKind;

use super::Arch;

const BREAKPOINT_VECTOR: u8 = 3;

impl ExceptionSelfTest for Arch {
    fn exception_self_test() -> ! {
        exception::run_self_test::<Self>(
            BREAKPOINT_VECTOR,
            <Self as ExceptionSelfTest>::exception_self_test as *const () as usize,
        )
    }
}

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
