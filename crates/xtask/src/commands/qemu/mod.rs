mod command;
mod disk;
mod exception;
mod output;

use crate::platform::{AccelChoice, Target};

pub(crate) use command::{
    boot_disk_args, linux_command, prepare_firmware_vars, prepare_runtime_image, qemu_command,
    scaled, Machine, DEFAULT_CPUS, DEFAULT_MEMORY, HEADLESS,
};
pub(crate) use disk::{drive_args, null_drive_args, DiskDevice, Drive, RNG_ARGS};
pub(crate) use exception::run_exception_test;
pub(crate) use output::{spawn_stderr_reader, spawn_stdout_reader, QemuOutput};

pub(crate) fn run_qemu(
    target: Target,
    accel: AccelChoice,
    cpus: u32,
    disk: Option<DiskDevice>,
    net: bool,
) -> Result<(), String> {
    command::run_qemu(target, accel, cpus, disk, net)
}
