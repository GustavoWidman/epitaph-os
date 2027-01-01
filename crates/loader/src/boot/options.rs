//! The options of the boot entry that are for the loader.

use uefi::{CStr16, Status};

/// The file of the boot volume that an option names, as the firmware writes
/// paths. A path that does not fit `buffer` is an error, since the entry then
/// means another file than the default one.
pub(super) fn path<'a>(name: &[u8], buffer: &'a mut [u16]) -> Result<&'a CStr16, Status> {
    let path = buffer
        .get_mut(..name.len() + 1)
        .ok_or(Status::INVALID_PARAMETER)?;
    let (end, text) = path.split_last_mut().ok_or(Status::INVALID_PARAMETER)?;
    for (unit, &byte) in text.iter_mut().zip(name) {
        *unit = if byte == b'/' { b'\\' } else { byte }.into();
    }
    *end = 0;
    CStr16::from_u16_with_nul(path).map_err(|_| Status::INVALID_PARAMETER)
}
