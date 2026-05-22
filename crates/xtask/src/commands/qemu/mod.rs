mod boot;
mod command;
mod exception;
mod output;
mod symbol;

use crate::platform::Target;

pub(crate) fn run_qemu(target: Target) -> Result<(), String> {
    command::run_qemu(target)
}

pub(crate) use boot::{BootMarkerCase, MARKER_CASES};
pub(crate) use exception::{ExceptionCase, CASES as EXCEPTION_CASES};

pub(crate) fn test_marker(case: BootMarkerCase) -> Result<(), String> {
    boot::test_marker_case(case)
}

pub(crate) fn test_exception(case: ExceptionCase) -> Result<(), String> {
    exception::test_exception_case(case)
}
