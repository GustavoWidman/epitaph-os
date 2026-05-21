mod boot;
mod command;
mod output;
mod symbol;
mod zombie;

use crate::platform::Target;

pub(crate) fn run_qemu(target: Target) -> Result<(), String> {
    command::run_qemu(target)
}

pub(crate) fn test_boot(target: Target) -> Result<(), String> {
    boot::test_boot(target)
}

pub(crate) fn test_zombie_named_call(target: Target) -> Result<(), String> {
    zombie::test_zombie_named_call(target)
}

pub(crate) fn test_zombie_exec_breakpoint(target: Target) -> Result<(), String> {
    zombie::test_zombie_exec_breakpoint(target)
}
