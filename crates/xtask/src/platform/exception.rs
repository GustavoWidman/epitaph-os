use super::Target;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExceptionKind {
    Breakpoint,
    PageFault,
    UndefinedInstruction,
}

impl ExceptionKind {
    pub(crate) const ALL: [Self; 3] = [
        Self::Breakpoint,
        Self::PageFault,
        Self::UndefinedInstruction,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Breakpoint => "breakpoint",
            Self::PageFault => "page_fault",
            Self::UndefinedInstruction => "undefined_instruction",
        }
    }

    pub(crate) fn patch_bytes_for_target(self, target: Target) -> Vec<u8> {
        match (self, target) {
            (Self::Breakpoint, Target::X86_64) => vec![0xcc],
            (Self::Breakpoint, Target::Aarch64) => vec![0x00, 0x00, 0x20, 0xd4],
            (Self::PageFault, Target::X86_64) => vec![0x8b, 0x00],
            (Self::PageFault, Target::Aarch64) => vec![0x01, 0x00, 0x40, 0xf9],
            (Self::UndefinedInstruction, Target::X86_64) => vec![0x0f, 0x0b],
            (Self::UndefinedInstruction, Target::Aarch64) => vec![0x00, 0x00, 0x00, 0x00],
        }
    }
}
