pub(crate) mod build;
mod flash;
pub(crate) mod image;
mod qemu;

use crate::platform::Target;

pub(crate) use self::flash::flash;
pub(crate) use self::image::image;
pub(crate) use self::qemu::{
    linux_command, prepare_firmware_vars, prepare_runtime_image, qemu_command, run_exception_test,
    run_qemu, scaled, spawn_stderr_reader, spawn_stdout_reader, QemuOutput, DEFAULT_CPUS,
    DEFAULT_MEMORY, HEADLESS,
};

pub(crate) fn build(target: Target) -> Result<(), String> {
    build::build(target)
}

pub(crate) fn initramfs(target: Target) -> Result<(), String> {
    let path = crate::initramfs::build_initramfs(target)?;
    println!("wrote {}", path.display());
    Ok(())
}
