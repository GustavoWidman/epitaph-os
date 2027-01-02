pub(crate) mod build;
mod flash;
mod host;
pub(crate) mod image;
mod lint;
mod package;
mod qemu;

use crate::platform::Target;

pub(crate) use self::build::{Compilers, Flavor};
pub(crate) use self::flash::flash;
pub(crate) use self::host::{host, HostPart};
pub(crate) use self::image::{disk, image};
pub(crate) use self::lint::lint;
pub(crate) use self::package::{package, Part};
pub(crate) use self::qemu::{
    behind_bridges, boot_disk_args, drive_args, firmware_args, flash_args, linux_command,
    null_drive_args, prepare_firmware_vars, prepare_runtime_image, qemu_command,
    run_exception_test, run_qemu, scaled, slow_flush_args, spawn_stderr_reader,
    spawn_stdout_reader, wait_for_serial_contains, DiskDevice, Drive, Limit, Machine, QemuOutput,
    RunOptions, DEFAULT_CPUS, DEFAULT_MEMORY, HEADLESS, HOST_CONSOLE, RNG_ARGS,
};

pub(crate) fn build(target: Target) -> Result<(), String> {
    build::build(target)
}

pub(crate) fn initramfs(target: Target) -> Result<(), String> {
    let path = crate::initramfs::build_initramfs(&Compilers::new(target, Flavor::Release))?;
    println!("wrote {}", path.display());
    Ok(())
}
