use crate::arch::contract::exception as contract;
use crate::exception::ExceptionKind;

const BREAKPOINT_EXCEPTION_CLASS: u8 = 0b111100;

pub struct Exceptions;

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

    fn install(self) {}

    fn classify(self, exception_class: Self::Code) -> ExceptionKind {
        match exception_class {
            BREAKPOINT_EXCEPTION_CLASS => ExceptionKind::Breakpoint,
            0b100000 | 0b100001 | 0b100100 | 0b100101 => ExceptionKind::PageFault,
            _ => ExceptionKind::Unknown,
        }
    }
}
