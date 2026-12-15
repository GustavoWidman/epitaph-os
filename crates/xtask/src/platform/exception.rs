use super::Target;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExceptionKind {
    Breakpoint,
    PageFault,
    UndefinedInstruction,
    StackOverflow,
}

impl ExceptionKind {
    pub(crate) const ALL: [Self; 4] = [
        Self::Breakpoint,
        Self::PageFault,
        Self::UndefinedInstruction,
        Self::StackOverflow,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Breakpoint => "breakpoint",
            Self::PageFault => "page_fault",
            Self::UndefinedInstruction => "undefined_instruction",
            Self::StackOverflow => "stack_overflow",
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
            // `push rax`, then a jump back to it.
            (Self::StackOverflow, Target::X86_64) => vec![0x50, 0xeb, 0xfd],
            // `str x0, [sp, #-16]!`, then a branch back to it.
            (Self::StackOverflow, Target::Aarch64) => {
                vec![0xe0, 0x0f, 0x1f, 0xf8, 0xff, 0xff, 0xff, 0x17]
            }
        }
    }
}
