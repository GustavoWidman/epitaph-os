use crate::arch::Arch;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExceptionKind {
    Breakpoint,
    PageFault,
    UndefinedInstruction,
    GeneralProtection,
    DoubleFault,
    Unknown,
}

impl ExceptionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Breakpoint => "breakpoint",
            Self::PageFault => "page_fault",
            Self::UndefinedInstruction => "undefined_instruction",
            Self::GeneralProtection => "general_protection",
            Self::DoubleFault => "double_fault",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExceptionContext {
    pub kind: ExceptionKind,
    pub faulting_address: Option<usize>,
    pub instruction_pointer: Option<usize>,
}

impl ExceptionContext {
    pub const fn new(kind: ExceptionKind) -> Self {
        Self {
            kind,
            faulting_address: None,
            instruction_pointer: None,
        }
    }
}

pub trait ExceptionSink {
    fn handle(&self, context: &ExceptionContext) -> !;
}

pub trait RawExceptionMetadata {
    fn write_raw(&self);
}

impl RawExceptionMetadata for () {
    fn write_raw(&self) {}
}

pub struct SerialExceptionSink;

impl SerialExceptionSink {
    pub const fn new() -> Self {
        Self
    }

    pub fn handle_with_metadata(
        &self,
        context: &ExceptionContext,
        metadata: &impl RawExceptionMetadata,
    ) -> ! {
        Arch::serial().write_str("Epitaph exception kind=");
        Arch::serial().write_str(context.kind.as_str());
        if let Some(address) = context.faulting_address {
            Arch::serial().write_str(" fault_addr=");
            write_usize_hex(address);
        }
        if let Some(address) = context.instruction_pointer {
            Arch::serial().write_str(" ip=");
            write_usize_hex(address);
        }
        metadata.write_raw();
        Arch::serial().write_str("\r\n");
        Arch::cpu().halt()
    }
}

impl Default for SerialExceptionSink {
    fn default() -> Self {
        Self::new()
    }
}

impl ExceptionSink for SerialExceptionSink {
    fn handle(&self, context: &ExceptionContext) -> ! {
        self.handle_with_metadata(context, &())
    }
}

pub(crate) fn write_usize_hex(value: usize) {
    Arch::serial().write_str("0x");
    write_u64_hex(value as u64, 16);
}

pub(crate) fn write_u64_hex(value: u64, digits: usize) {
    for index in (0..digits).rev() {
        let digit = ((value >> (index * 4)) & 0xf) as u8;
        Arch::serial().write_byte(match digit {
            0..=9 => b'0' + digit,
            _ => b'a' + (digit - 10),
        });
    }
}
