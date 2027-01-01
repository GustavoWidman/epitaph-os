#![no_std]

#[cfg(test)]
extern crate std;

pub mod elf;
pub mod map;
pub mod pe;
pub mod source;
pub mod tables;

pub const BOOT_INFO_VERSION: u32 = 9;

/// The most bytes of random seed the loader hands over.
pub const SEED_MAX: usize = 64;

/// Where the table is in the copy of the firmware's SMBIOS data, after the
/// entry point, whose length is in itself.
pub const SMBIOS_TABLE: usize = 32;

pub const PAGE_SIZE: u64 = 4096;

/// Virtual address of physical address 0 in the direct map.
pub const PHYS_OFFSET: u64 = 0xffff_8000_0000_0000;
/// The addresses that a kernel can be linked at, but for the last page, whose
/// end no address has.
pub const KERNEL_IMAGE_BASE: u64 = 0xffff_ffff_8000_0000;
pub const KERNEL_IMAGE_END: u64 = 0xffff_ffff_ffff_f000;

/// Where the RAM ends that the kernel uses and the direct map has. The kernel
/// notes a frame by its number in 32 bits, and all ones for none.
pub const RAM_END: u64 = (u32::MAX as u64) * PAGE_SIZE;

pub const UEFI_MEMORY_DESCRIPTOR_VERSION: u32 = 1;

pub const UEFI_MEMORY_TYPE_RESERVED: u32 = 0;
pub const UEFI_MEMORY_TYPE_LOADER_CODE: u32 = 1;
pub const UEFI_MEMORY_TYPE_LOADER_DATA: u32 = 2;
pub const UEFI_MEMORY_TYPE_BOOT_SERVICES_CODE: u32 = 3;
pub const UEFI_MEMORY_TYPE_BOOT_SERVICES_DATA: u32 = 4;
pub const UEFI_MEMORY_TYPE_RUNTIME_SERVICES_CODE: u32 = 5;
pub const UEFI_MEMORY_TYPE_RUNTIME_SERVICES_DATA: u32 = 6;
pub const UEFI_MEMORY_TYPE_CONVENTIONAL: u32 = 7;
pub const UEFI_MEMORY_TYPE_UNUSABLE: u32 = 8;
pub const UEFI_MEMORY_TYPE_ACPI_RECLAIM: u32 = 9;
pub const UEFI_MEMORY_TYPE_ACPI_NVS: u32 = 10;
pub const UEFI_MEMORY_TYPE_MMIO: u32 = 11;
pub const UEFI_MEMORY_TYPE_MMIO_PORT_SPACE: u32 = 12;
pub const UEFI_MEMORY_TYPE_PAL_CODE: u32 = 13;
pub const UEFI_MEMORY_TYPE_PERSISTENT: u32 = 14;

/// How memory may be cached, of an [`EfiMemoryDescriptor`]'s attributes: with
/// writes put together, and as ordinary memory is.
pub const UEFI_MEMORY_WC: u64 = 1 << 1;
pub const UEFI_MEMORY_WB: u64 = 1 << 3;
/// The firmware's runtime services use the range, whatever its type.
pub const UEFI_MEMORY_RUNTIME: u64 = 1 << 63;

/// OS-loader memory types (UEFI reserves 0x8000_0000 and up for OS loaders).
/// The kernel never hands these frames to its allocator.
pub const MEMORY_TYPE_KERNEL_IMAGE: u32 = 0x8000_0000;
pub const MEMORY_TYPE_PAGE_TABLES: u32 = 0x8000_0001;
pub const MEMORY_TYPE_BOOT_DATA: u32 = 0x8000_0002;
pub const MEMORY_TYPE_INITRD: u32 = 0x8000_0003;
/// What an interrupt controller may go on reading and writing, whichever
/// kernel runs. The kernel finds it through the controller's registers.
pub const MEMORY_TYPE_INTERRUPT_TABLES: u32 = 0x8000_0004;
/// The page that leads to what the last kernel left of its programs. With it
/// in the map, a usable range may still hold their memory.
pub const MEMORY_TYPE_HANDOVER: u32 = 0x8000_0005;
/// Where the last kernel had its notes on frames, and the next one puts its
/// own. Only with [`MEMORY_TYPE_HANDOVER`].
pub const MEMORY_TYPE_FRAME_NOTES: u32 = 0x8000_0006;

/// Handoff from the loader to the kernel.
///
/// The loader passes the direct-map address of this structure. Every `*_phys`
/// field is a physical address; the kernel reaches it at `phys + phys_offset`.
/// A kernel that starts another one does the loader's part.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BootInfo {
    pub version: u32,
    pub memory_map_desc_version: u32,
    pub memory_map_phys: u64,
    pub memory_map_len: u64,
    pub memory_map_desc_size: u64,
    /// The memory map without what was loaded for a kernel, in descriptors
    /// of the same size. Who starts the next kernel begins with this one.
    /// After the loader it is the memory map itself, where the ranges with an
    /// OS-loader type are what was loaded.
    pub firmware_map_phys: u64,
    pub firmware_map_len: u64,
    pub phys_offset: u64,
    /// The first page of the kernel's image. The others need not follow it:
    /// the image is in one piece only at the address it is linked at.
    pub kernel_phys_base: u64,
    pub kernel_virt_base: u64,
    pub kernel_size: u64,
    pub rsdp_addr: u64,
    /// Where the initramfs archive is: that many [`BootRange`]s, none when
    /// there is no archive.
    pub initrd_ranges_phys: u64,
    pub initrd_ranges_count: u64,
    /// The command line, in ASCII. It lies in `MEMORY_TYPE_BOOT_DATA`.
    pub cmdline_phys: u64,
    pub cmdline_len: u64,
    /// Random bytes for the kernel's generator, at most `SEED_MAX` and
    /// maybe none, in `MEMORY_TYPE_BOOT_DATA`. Each is as good as the
    /// firmware's own randomness. The kernel wipes them once it took them.
    pub seed_phys: u64,
    pub seed_len: u64,
    /// The entry point of the firmware's SMBIOS table and from `SMBIOS_TABLE`
    /// on the table, copied to `MEMORY_TYPE_BOOT_DATA`, or zero for both when
    /// there is none.
    pub smbios_phys: u64,
    pub smbios_len: u64,
    pub framebuffer: Framebuffer,
    /// The firmware's system table, which leads to its runtime services.
    pub efi_system_table: u64,
    /// Which of the services work, a bit for each as in the table
    /// `EFI_RT_PROPERTIES_TABLE`.
    pub efi_supported: u64,
    /// A copy of the firmware's `EFI_MEMORY_ATTRIBUTES_TABLE` in
    /// `MEMORY_TYPE_BOOT_DATA`, or zero for both when there is none.
    pub efi_attributes_phys: u64,
    pub efi_attributes_len: u64,
}

impl BootInfo {
    /// Whether another kernel wrote this, and not the loader, for which both
    /// memory maps are one.
    pub fn is_from_a_kernel(&self) -> bool {
        self.firmware_map_phys != self.memory_map_phys
    }
}

/// A piece of memory. It starts at a page, and where another one continues it,
/// it ends at one.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootRange {
    pub phys: u64,
    pub len: u64,
}

/// The screen as the firmware set it up: rows of pixels of four bytes each.
/// All zero if there is none that others may write to.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Framebuffer {
    pub phys: u64,
    pub len: u64,
    pub width: u32,
    pub height: u32,
    /// The pixels from the start of one row to that of the next.
    pub stride: u32,
    /// Which bits of a pixel, as a little-endian word, are of which color.
    pub red: u32,
    pub green: u32,
    pub blue: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EfiMemoryDescriptor {
    pub memory_type: u32,
    pub _pad: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub page_count: u64,
    pub attributes: u64,
}

impl EfiMemoryDescriptor {
    pub const fn end(&self) -> u64 {
        self.physical_start + self.page_count * PAGE_SIZE
    }

    /// Whether the firmware's runtime services need the range for as long as
    /// the machine runs.
    pub const fn is_runtime(&self) -> bool {
        self.attributes & UEFI_MEMORY_RUNTIME != 0
    }

    /// Whether the kernel may hand the range to its page allocator once the
    /// loader has jumped to it.
    pub const fn is_usable(&self) -> bool {
        !self.is_runtime()
            && matches!(
                self.memory_type,
                UEFI_MEMORY_TYPE_CONVENTIONAL
                    | UEFI_MEMORY_TYPE_LOADER_CODE
                    | UEFI_MEMORY_TYPE_LOADER_DATA
                    | UEFI_MEMORY_TYPE_BOOT_SERVICES_CODE
                    | UEFI_MEMORY_TYPE_BOOT_SERVICES_DATA
            )
    }
}

/// Whether a range of this type holds what was loaded for a kernel.
pub const fn memory_type_is_loaded(memory_type: u32) -> bool {
    matches!(
        memory_type,
        MEMORY_TYPE_KERNEL_IMAGE
            | MEMORY_TYPE_PAGE_TABLES
            | MEMORY_TYPE_BOOT_DATA
            | MEMORY_TYPE_INITRD
            | MEMORY_TYPE_INTERRUPT_TABLES
            | MEMORY_TYPE_HANDOVER
            | MEMORY_TYPE_FRAME_NOTES
    )
}

/// Whether a range of this type is RAM that belongs in the direct map.
pub const fn memory_type_is_ram(memory_type: u32) -> bool {
    !matches!(
        memory_type,
        UEFI_MEMORY_TYPE_RESERVED
            | UEFI_MEMORY_TYPE_UNUSABLE
            | UEFI_MEMORY_TYPE_MMIO
            | UEFI_MEMORY_TYPE_MMIO_PORT_SPACE
            | UEFI_MEMORY_TYPE_PAL_CODE
    )
}

/// The most characters of the command line that the loader has room for. It
/// shares a page with `BootInfo`, the place of the initramfs and the random
/// seed.
/// `nixos/installed/entries.py` writes no longer one.
pub const COMMAND_LINE_MAX: usize =
    PAGE_SIZE as usize - size_of::<BootInfo>() - size_of::<BootRange>() - SEED_MAX;

/// Writes the options of a boot entry to `buffer` as ASCII, `?` for what is
/// not, and returns their length. `None` if they do not fit: the end of the
/// line may have the option that brings the machine back if the boot fails.
pub fn command_line(options: &[u16], buffer: &mut [u8]) -> Option<usize> {
    let line = buffer.get_mut(..options.len())?;
    for (byte, &option) in line.iter_mut().zip(options) {
        *byte = u8::try_from(option)
            .ok()
            .filter(|ascii| matches!(ascii, b' '..=b'~'))
            .unwrap_or(b'?');
    }
    Some(options.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(memory_type: u32, attributes: u64) -> EfiMemoryDescriptor {
        EfiMemoryDescriptor {
            memory_type,
            attributes,
            ..EfiMemoryDescriptor::default()
        }
    }

    #[test]
    fn runtime_services_keep_their_memory() {
        for memory_type in [
            UEFI_MEMORY_TYPE_RUNTIME_SERVICES_CODE,
            UEFI_MEMORY_TYPE_RUNTIME_SERVICES_DATA,
        ] {
            assert!(!range(memory_type, UEFI_MEMORY_WB).is_usable());
        }
        // Firmware marks other ranges that its services use.
        let data = UEFI_MEMORY_TYPE_BOOT_SERVICES_DATA;
        assert!(range(data, UEFI_MEMORY_WB).is_usable());
        assert!(!range(data, UEFI_MEMORY_WB | UEFI_MEMORY_RUNTIME).is_usable());
    }

    #[test]
    fn what_the_loader_leaves_for_the_kernel_is_kept() {
        for memory_type in [MEMORY_TYPE_KERNEL_IMAGE, MEMORY_TYPE_BOOT_DATA] {
            assert!(!range(memory_type, UEFI_MEMORY_WB).is_usable());
        }
        assert!(range(UEFI_MEMORY_TYPE_CONVENTIONAL, UEFI_MEMORY_WB).is_usable());
    }

    #[test]
    fn the_installer_knows_the_longest_command_line() {
        let installer = include_str!("../../../nixos/installed/entries.py");
        let value = installer
            .lines()
            .find_map(|line| line.strip_prefix("COMMAND_LINE_MAX = "))
            .and_then(|value| value.parse().ok());
        assert_eq!(value, Some(COMMAND_LINE_MAX));
    }

    #[test]
    fn a_command_line_is_whole_or_refused() {
        let options = [b'a'.into(), 0xe9, b' '.into(), 7, b'~'.into()];
        let mut buffer = [0; 6];
        assert_eq!(command_line(&options, &mut buffer), Some(5));
        assert_eq!(&buffer, b"a? ?~\0");
        assert_eq!(command_line(&options, &mut buffer[..5]), Some(5));
        assert_eq!(command_line(&options, &mut buffer[..4]), None);
        assert_eq!(command_line(&[], &mut []), Some(0));
    }
}
