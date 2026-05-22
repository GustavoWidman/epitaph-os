#![no_std]

pub mod arch;
pub mod exception;

use core::mem;

use epitaph_boot::{
    BootInfo, EfiMemoryDescriptor, BOOT_INFO_VERSION, UEFI_MEMORY_TYPE_CONVENTIONAL,
};

#[unsafe(no_mangle)]
pub extern "C" fn kernel_main(boot_info: *const BootInfo) -> ! {
    arch::Arch::serial().write_str("Epitaph kernel entered\r\n");
    arch::Arch::exceptions().install();

    report_boot_info(boot_info);

    #[cfg(feature = "gdbstub-breakpoint-test")]
    {
        arch::run_gdbstub_breakpoint_test();
    }

    #[cfg(not(feature = "gdbstub-breakpoint-test"))]
    arch::Arch::cpu().halt()
}

fn report_boot_info(boot_info: *const BootInfo) {
    if let Some(boot_info) = unsafe { boot_info.as_ref() } {
        if boot_info.version == BOOT_INFO_VERSION {
            report_memory_map(boot_info);
        } else {
            arch::Arch::serial().write_str("Epitaph boot info version mismatch\r\n");
        }
    } else {
        arch::Arch::serial().write_str("Epitaph boot info pointer null\r\n");
    }
}

fn report_memory_map(boot_info: &BootInfo) {
    if boot_info.memory_map_ptr == 0
        || boot_info.memory_map_desc_size < mem::size_of::<EfiMemoryDescriptor>()
        || !boot_info
            .memory_map_len
            .is_multiple_of(boot_info.memory_map_desc_size)
    {
        arch::Arch::serial().write_str("Epitaph boot info memory map invalid\r\n");
        return;
    }

    let descriptor_count = boot_info.memory_map_len / boot_info.memory_map_desc_size;
    let mut usable = 0usize;
    let mut reserved = 0usize;

    for index in 0..descriptor_count {
        let Some(offset) = index.checked_mul(boot_info.memory_map_desc_size) else {
            arch::Arch::serial().write_str("Epitaph boot info memory map invalid\r\n");
            return;
        };
        let descriptor = unsafe {
            &*((boot_info.memory_map_ptr as *const u8)
                .add(offset)
                .cast::<EfiMemoryDescriptor>())
        };
        if descriptor.memory_type == UEFI_MEMORY_TYPE_CONVENTIONAL {
            usable += 1;
        } else {
            reserved += 1;
        }
    }

    arch::Arch::serial().write_str("Epitaph boot info mmap_descs=");
    write_usize(descriptor_count);
    arch::Arch::serial().write_str(" usable=");
    write_usize(usable);
    arch::Arch::serial().write_str(" reserved=");
    write_usize(reserved);
    arch::Arch::serial().write_str(" bytes=");
    write_usize(boot_info.memory_map_len);
    arch::Arch::serial().write_str("\r\n");
}

fn write_usize(value: usize) {
    write_u64(value as u64);
}

fn write_u64(mut value: u64) {
    if value == 0 {
        arch::Arch::serial().write_byte(b'0');
        return;
    }

    let mut buffer = [0u8; 20];
    let mut len = 0;

    while value != 0 {
        buffer[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }

    while len != 0 {
        len -= 1;
        arch::Arch::serial().write_byte(buffer[len]);
    }
}
