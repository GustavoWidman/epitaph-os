//! The options of the boot entry that are for the loader.

use uefi::{CStr16, Status};

/// The file of the boot volume that the last `<key>=` of `options` names, up
/// to a lone `--`, as the firmware writes paths. A path that does not fit
/// `buffer` is an error, since the entry then means another file than the
/// default one.
pub(super) fn path<'a>(
    options: &[u8],
    key: &str,
    buffer: &'a mut [u16],
) -> Result<Option<&'a CStr16>, Status> {
    let value = options
        .split(|&byte| byte == b' ')
        .take_while(|&option| option != b"--")
        .filter_map(|option| option.strip_prefix(key.as_bytes())?.strip_prefix(b"="))
        .last();
    let Some(value) = value else {
        return Ok(None);
    };
    let path = buffer
        .get_mut(..value.len() + 1)
        .ok_or(Status::INVALID_PARAMETER)?;
    let (end, text) = path.split_last_mut().ok_or(Status::INVALID_PARAMETER)?;
    for (unit, &byte) in text.iter_mut().zip(value) {
        *unit = if byte == b'/' { b'\\' } else { byte }.into();
    }
    *end = 0;
    CStr16::from_u16_with_nul(path)
        .map(Some)
        .map_err(|_| Status::INVALID_PARAMETER)
}
