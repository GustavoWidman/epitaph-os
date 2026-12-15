mod command;
mod exception;
mod output;

use crate::platform::Target;

pub(crate) use command::{
    linux_command, prepare_firmware_vars, prepare_runtime_image, qemu_command, scaled,
    DEFAULT_CPUS, DEFAULT_MEMORY, HEADLESS,
};
pub(crate) use exception::run_exception_test;
pub(crate) use output::{spawn_stderr_reader, spawn_stdout_reader, QemuOutput};

pub(crate) fn run_qemu(target: Target, cpus: u32) -> Result<(), String> {
    command::run_qemu(target, cpus)
}
