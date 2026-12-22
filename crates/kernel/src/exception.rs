use core::fmt;

use crate::{calls::Stop, console, fatal};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExceptionKind {
    Breakpoint,
    PageFault,
    UndefinedInstruction,
    GeneralProtection,
    DoubleFault,
    StackOverflow,
    #[cfg(target_arch = "x86_64")]
    MachineCheck,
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
            Self::StackOverflow => "stack_overflow",
            #[cfg(target_arch = "x86_64")]
            Self::MachineCheck => "machine_check",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExceptionContext {
    pub kind: ExceptionKind,
    pub faulting_address: Option<usize>,
    pub instruction_pointer: Option<usize>,
    /// The stack pointer at the exception, and the link register on a
    /// machine with one.
    pub stack_pointer: Option<usize>,
    pub link_register: Option<usize>,
}

impl ExceptionContext {
    pub const fn new(kind: ExceptionKind) -> Self {
        Self {
            kind,
            faulting_address: None,
            instruction_pointer: None,
            stack_pointer: None,
            link_register: None,
        }
    }
}

/// The end of a kernel that raised an exception it has no answer to. `raw` is
/// what the CPU says of it.
pub(crate) fn report(context: &ExceptionContext, raw: &dyn fmt::Display) -> ! {
    let report = Report { context, raw };
    fatal::stop_others();
    {
        let _console = console::hold();
        console::print_unlocked(format_args!("Epitaph {report}\n"));
        if let Some(stack_pointer) = context.stack_pointer {
            let stop = Stop {
                at: context.instruction_pointer,
                link: context.link_register,
                stack_pointer,
            };
            stop.print();
        }
        #[cfg(feature = "ktest")]
        if !crate::test::probes() {
            crate::test::abort("exception", &report);
        }
    }
    fatal::end()
}

struct Report<'a> {
    context: &'a ExceptionContext,
    raw: &'a dyn fmt::Display,
}

impl fmt::Display for Report<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exception kind={}", self.context.kind.as_str())?;
        if let Some(address) = self.context.faulting_address {
            write!(f, " fault_addr={address:#018x}")?;
        }
        if let Some(address) = self.context.instruction_pointer {
            write!(f, " ip={address:#018x}")?;
        }
        write!(f, " {}", self.raw)
    }
}
