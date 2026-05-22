#![no_std]

pub mod arch;
pub mod exception;
pub mod memory;

use epitaph_boot::{BootInfo, BOOT_INFO_VERSION};

use crate::memory::physical::{InitError, PhysicalPageAllocator};

#[unsafe(no_mangle)]
pub extern "C" fn kernel_main(boot_info: *const BootInfo) -> ! {
    arch::Arch::serial().write_str("Epitaph kernel entered\r\n");
    arch::Arch::exceptions().install();

    report_boot_info(boot_info);

    #[cfg(feature = "gdbstub-exception-test")]
    {
        arch::run_gdbstub_exception_test();
    }

    #[cfg(not(feature = "gdbstub-exception-test"))]
    arch::Arch::cpu().halt()
}

fn report_boot_info(boot_info: *const BootInfo) {
    if let Some(boot_info) = unsafe { boot_info.as_ref() } {
        if boot_info.version == BOOT_INFO_VERSION {
            report_memory_map(boot_info);
            report_physical_memory(boot_info);
        } else {
            arch::Arch::serial().write_str("Epitaph boot info version mismatch\r\n");
        }
    } else {
        arch::Arch::serial().write_str("Epitaph boot info pointer null\r\n");
    }
}

fn report_memory_map(boot_info: &BootInfo) {
    match memory::physical::BootMemoryMap::from_boot_info(boot_info) {
        Ok(memory_map) => {
            let descriptor_count = memory_map.descriptor_count();
            let mut usable = 0usize;
            let mut reserved = 0usize;

            for descriptor in memory_map.descriptors() {
                match descriptor {
                    Ok(descriptor) => {
                        if descriptor.memory_type == epitaph_boot::UEFI_MEMORY_TYPE_CONVENTIONAL {
                            usable += 1;
                        } else {
                            reserved += 1;
                        }
                    }
                    Err(_) => {
                        arch::Arch::serial().write_str("Epitaph boot info memory map invalid\r\n");
                        return;
                    }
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
        Err(_) => arch::Arch::serial().write_str("Epitaph boot info memory map invalid\r\n"),
    }
}

fn report_physical_memory(boot_info: &BootInfo) {
    match PhysicalPageAllocator::from_boot_info(boot_info) {
        Ok(mut allocator) => {
            let pages = match allocator.available_pages() {
                Ok(pages) => pages,
                Err(err) => {
                    write_pmm_init_error(err);
                    return;
                }
            };

            arch::Arch::serial().write_str("Epitaph pmm ranges=");
            write_usize(allocator.range_count());
            arch::Arch::serial().write_str(" pages=");
            write_usize(pages);
            arch::Arch::serial().write_str("\r\n");

            match allocator.allocate_one() {
                Some(_) => arch::Arch::serial().write_str("Epitaph pmm smoke alloc=ok\r\n"),
                None => arch::Arch::serial().write_str("Epitaph pmm smoke alloc=err\r\n"),
            }
        }
        Err(err) => write_pmm_init_error(err),
    }
}

fn write_pmm_init_error(err: InitError) {
    arch::Arch::serial().write_str("Epitaph pmm init=err kind=");
    let label = match err {
        InitError::InvalidMemoryMap => "invalid-memory-map",
        InitError::AddressOverflow => "address-overflow",
        InitError::TooManyRanges => "too-many-ranges",
    };
    arch::Arch::serial().write_str(label);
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
