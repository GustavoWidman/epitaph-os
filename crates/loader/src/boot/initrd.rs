//! The initramfs that the boot manager has in memory. Like Linux, the loader
//! asks for it at a device path that stands for nothing else.

use core::ptr;

use epitaph_boot::MEMORY_TYPE_INITRD;
use uefi::boot::{self, MemoryType, OpenProtocolAttributes, OpenProtocolParams};
use uefi::proto::{device_path::DevicePath, media::load_file::LoadFile2};
use uefi::{Handle, Status};
use uefi_raw::protocol::media::LoadFile2Protocol;

use super::allocate_bytes;

/// The vendor's medium `LINUX_EFI_INITRD_MEDIA_GUID`, and the end of the path.
#[rustfmt::skip]
const PLACE: [u8; 24] = [
    4, 3, 20, 0,
    0x27, 0xe4, 0x68, 0x55, 0xfc, 0x68, 0x3d, 0x4f,
    0xac, 0x74, 0xca, 0x55, 0x52, 0x31, 0xcc, 0x68,
    0x7f, 0xff, 4, 0,
];

/// Who has the initramfs, if somebody does.
pub(super) fn find() -> Option<Handle> {
    let mut path = <&DevicePath>::try_from(&PLACE[..]).ok()?;
    boot::locate_device_path::<LoadFile2>(&mut path).ok()
}

/// Has the owner copy it into pages of its memory type.
pub(super) fn load(owner: Handle) -> Result<&'static [u8], Status> {
    let params = OpenProtocolParams {
        handle: owner,
        agent: boot::image_handle(),
        controller: None,
    };
    // SAFETY: the boot manager keeps the protocol until the loader returns to
    // it, and nothing else uses it.
    let protocol =
        unsafe { boot::open_protocol::<LoadFile2>(params, OpenProtocolAttributes::GetProtocol) };
    let mut protocol = protocol.map_err(|err| err.status())?;
    let this = ptr::from_mut(&mut *protocol).cast::<LoadFile2Protocol>();
    let copy = |len: &mut usize, to: *mut u8| {
        // SAFETY: `LoadFile2` is that structure, and `to` has room for `len`
        // bytes, or is null to ask how many there are.
        unsafe { ((*this).load_file)(this, PLACE.as_ptr().cast(), false, len, to.cast()) }
    };
    let mut len = 0;
    match copy(&mut len, ptr::null_mut()) {
        Status::BUFFER_TOO_SMALL => {}
        Status::SUCCESS => return Ok(&[]),
        status => return Err(status),
    }
    let bytes = allocate_bytes(MemoryType(MEMORY_TYPE_INITRD), len)?;
    match copy(&mut len, bytes.as_mut_ptr()) {
        Status::SUCCESS => Ok(bytes),
        status => Err(status),
    }
}
