mod build;
mod flash;
mod image;
mod qemu;

use crate::platform::Target;

pub(crate) use self::flash::flash;
pub(crate) use self::image::image;
pub(crate) use self::qemu::{
    run_qemu, test_exception, test_marker, BootMarkerCase, ExceptionCase, EXCEPTION_CASES,
    MARKER_CASES,
};

pub(crate) fn build(target: Target) -> Result<(), String> {
    build::build(target)
}
