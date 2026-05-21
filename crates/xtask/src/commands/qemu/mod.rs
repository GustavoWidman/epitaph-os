mod boot;
mod command;
mod exception;
mod output;
mod symbol;

use crate::platform::Target;

pub(crate) fn run_qemu(target: Target) -> Result<(), String> {
    command::run_qemu(target)
}

pub(crate) fn test_boot(target: Target) -> Result<(), String> {
    boot::test_boot(target)
}

pub(crate) fn test_exception_breakpoint(target: Target) -> Result<(), String> {
    exception::test_exception_breakpoint(target)
}
