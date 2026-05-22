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

pub(crate) fn test_memory(target: Target) -> Result<(), String> {
    boot::test_memory(target)
}

pub(crate) fn test_mmu(target: Target) -> Result<(), String> {
    boot::test_mmu(target)
}

pub(crate) use exception::ExceptionCase;

pub(crate) fn test_exception(case: ExceptionCase) -> Result<(), String> {
    exception::test_exception_case(case)
}
