mod build;
mod flash;
mod image;
mod qemu;

use crate::platform::Target;

pub(crate) use self::flash::flash;
pub(crate) use self::image::image;
pub(crate) use self::qemu::{
    run_qemu, test_boot, test_exception, test_zombie_exec_breakpoint, test_zombie_named_call,
};

pub(crate) fn build(target: Target) -> Result<(), String> {
    build::build(target)
}
