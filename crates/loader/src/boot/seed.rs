//! Random bytes for the kernel: the firmware's generator, and the seed that
//! systemd-boot keeps on the boot volume and hands to the next stage.

use core::{ptr, slice};

use epitaph_boot::SEED_MAX;
use uefi::{boot, guid, proto::rng::Rng, Guid};

const HALF: usize = SEED_MAX / 2;

/// The configuration table `LINUX_EFI_RANDOM_SEED_TABLE`: a `u32` length
/// and that many bytes.
const SEED_TABLE: Guid = guid!("1ce1e5bc-7ceb-42f2-81e5-8aadf180f57b");

/// Puts up to half of `seed` from each source, and returns how much there
/// is in all.
pub(super) fn gather(seed: &mut [u8; SEED_MAX]) -> usize {
    let mut len = 0;
    if from_firmware(&mut seed[..HALF]).is_some() {
        len += HALF;
    }
    len + from_boot_manager(&mut seed[len..len + HALF]).unwrap_or(0)
}

fn from_firmware(seed: &mut [u8]) -> Option<()> {
    let handle = boot::get_handle_for_protocol::<Rng>().ok()?;
    let mut rng = boot::open_protocol_exclusive::<Rng>(handle).ok()?;
    rng.get_rng(None, seed).ok()
}

/// Takes the seed out of the table, so that no one after finds it there.
fn from_boot_manager(seed: &mut [u8]) -> Option<usize> {
    let table = uefi::system::with_config_table(|entries| {
        let entry = entries.iter().find(|entry| entry.guid == SEED_TABLE)?;
        Some(entry.address.cast_mut().cast::<u32>())
    })?;
    // SAFETY: that is the table's layout, and its installer is done with it.
    let bytes =
        unsafe { slice::from_raw_parts_mut(table.add(1).cast::<u8>(), table.read() as usize) };
    let len = bytes.len().min(seed.len());
    seed[..len].copy_from_slice(&bytes[..len]);
    for byte in bytes {
        // SAFETY: a byte of the slice. Volatile, as nothing reads it here.
        unsafe { ptr::write_volatile(byte, 0) };
    }
    // SAFETY: as above.
    unsafe { table.write(0) };
    Some(len)
}
