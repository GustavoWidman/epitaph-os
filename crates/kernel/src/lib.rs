#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod arch;
pub mod exception;
pub mod memory;
pub mod sync;
#[cfg(feature = "ktest")]
pub mod test;

use epitaph_boot::{BootInfo, BOOT_INFO_VERSION};

use crate::{
    arch::Arch,
    memory::{
        physical::{InitError, PhysicalAddress},
        pmm::{self, GlobalInitError},
    },
};

#[unsafe(no_mangle)]
pub extern "C" fn kernel_main(boot_info: *const BootInfo) -> ! {
    arch::CurrentArch::serial().write_str("Epitaph kernel entered\r\n");
    arch::CurrentArch::exceptions().install();

    report_boot_info(boot_info);

    let boot_info = match checked_boot_info(boot_info) {
        Some(boot_info) => boot_info,
        None => arch::CurrentArch::cpu().halt(),
    };

    report_heap_init(boot_info);
    memory::allocation_context::finish_bootstrap();
    finish_boot(boot_info)
}

fn checked_boot_info(boot_info: *const BootInfo) -> Option<&'static BootInfo> {
    let boot_info = unsafe { boot_info.as_ref() }?;
    (boot_info.version == BOOT_INFO_VERSION).then_some(boot_info)
}

#[cfg(feature = "ktest")]
fn finish_boot(boot_info: &BootInfo) -> ! {
    test::run(boot_info)
}

#[cfg(all(not(feature = "ktest"), feature = "probe"))]
fn finish_boot(_boot_info: &BootInfo) -> ! {
    arch::run_probe()
}

#[cfg(all(not(feature = "ktest"), not(feature = "probe")))]
fn finish_boot(_boot_info: &BootInfo) -> ! {
    arch::CurrentArch::cpu().halt()
}

fn report_boot_info(boot_info: *const BootInfo) {
    if let Some(boot_info) = unsafe { boot_info.as_ref() } {
        if boot_info.version == BOOT_INFO_VERSION {
            report_memory_map(boot_info);
            report_physical_memory(boot_info);
            report_mmu();
        } else {
            arch::CurrentArch::serial().write_str("Epitaph boot info version mismatch\r\n");
        }
    } else {
        arch::CurrentArch::serial().write_str("Epitaph boot info pointer null\r\n");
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
                        arch::CurrentArch::serial()
                            .write_str("Epitaph boot info memory map invalid\r\n");
                        return;
                    }
                }
            }

            arch::CurrentArch::serial().write_str("Epitaph boot info mmap_descs=");
            write_usize(descriptor_count);
            arch::CurrentArch::serial().write_str(" usable=");
            write_usize(usable);
            arch::CurrentArch::serial().write_str(" reserved=");
            write_usize(reserved);
            arch::CurrentArch::serial().write_str(" bytes=");
            write_usize(boot_info.memory_map_len);
            arch::CurrentArch::serial().write_str("\r\n");
        }
        Err(_) => arch::CurrentArch::serial().write_str("Epitaph boot info memory map invalid\r\n"),
    }
}

fn report_physical_memory(boot_info: &BootInfo) {
    let reserved_frames = match memory::reserved_boot_frames(boot_info) {
        Ok(reserved_frames) => reserved_frames,
        Err(err) => {
            write_pmm_global_init_error(err);
            return;
        }
    };

    let physical_memory = match pmm::init(boot_info, reserved_frames) {
        Ok(physical_memory) => physical_memory,
        Err(GlobalInitError::AlreadyInitialized) => match pmm::global() {
            Some(physical_memory) => physical_memory,
            None => {
                arch::CurrentArch::serial()
                    .write_str("Epitaph pmm init=err kind=not-initialized\r\n");
                return;
            }
        },
        Err(err) => {
            write_pmm_global_init_error(err);
            return;
        }
    };

    let pages = match physical_memory.available_pages() {
        Ok(pages) => pages,
        Err(err) => {
            write_pmm_init_error(err);
            return;
        }
    };

    arch::CurrentArch::serial().write_str("Epitaph pmm ranges=");
    write_usize(physical_memory.range_count());
    arch::CurrentArch::serial().write_str(" pages=");
    write_usize(pages);
    arch::CurrentArch::serial().write_str("\r\n");
}

fn report_mmu() {
    let state = arch::CurrentArch::mmu().translation_state();

    arch::CurrentArch::serial().write_str("Epitaph mmu enabled=");
    write_bool(state.enabled);
    arch::CurrentArch::serial().write_str(" root=");
    match state.root_table {
        Some(root_table) => write_physical_address(root_table.address()),
        None => arch::CurrentArch::serial().write_str("none"),
    }
    arch::CurrentArch::serial().write_str("\r\n");
}

fn report_heap_init(boot_info: &BootInfo) {
    match memory::heap::init(boot_info) {
        Ok(()) => {
            arch::CurrentArch::serial().write_str("Epitaph heap init=ok pages=");
            write_usize(memory::heap::HEAP_PAGE_COUNT);
            arch::CurrentArch::serial().write_str("\r\n");
        }
        Err(err) => {
            arch::CurrentArch::serial().write_str("Epitaph heap init=err kind=");
            arch::CurrentArch::serial().write_str(err.label());
            arch::CurrentArch::serial().write_str("\r\n");
            arch::CurrentArch::cpu().halt();
        }
    }
}

fn write_pmm_global_init_error(err: GlobalInitError) {
    arch::CurrentArch::serial().write_str("Epitaph pmm init=err kind=");
    let label = match err {
        GlobalInitError::AlreadyInitialized => "already-initialized",
        GlobalInitError::InvalidMemoryMap => "invalid-memory-map",
        GlobalInitError::AddressOverflow => "address-overflow",
        GlobalInitError::TooManyRanges => "too-many-ranges",
        GlobalInitError::TrackingCapacityExceeded => "tracking-capacity-exceeded",
        GlobalInitError::AccessFailed(err) => match err {
            pmm::AccessError::ForbiddenContext => "access-forbidden-context",
            pmm::AccessError::Busy => "access-busy",
            pmm::AccessError::Uninitialized => "access-uninitialized",
        },
    };
    arch::CurrentArch::serial().write_str(label);
    arch::CurrentArch::serial().write_str("\r\n");
}

fn write_pmm_init_error(err: InitError) {
    arch::CurrentArch::serial().write_str("Epitaph pmm init=err kind=");
    let label = match err {
        InitError::InvalidMemoryMap => "invalid-memory-map",
        InitError::AddressOverflow => "address-overflow",
        InitError::TooManyRanges => "too-many-ranges",
        InitError::TrackingCapacityExceeded => "tracking-capacity-exceeded",
    };
    arch::CurrentArch::serial().write_str(label);
    arch::CurrentArch::serial().write_str("\r\n");
}

fn write_usize(value: usize) {
    write_u64(value as u64);
}

fn write_bool(value: bool) {
    arch::CurrentArch::serial().write_str(if value { "true" } else { "false" });
}

fn write_physical_address(address: PhysicalAddress) {
    arch::CurrentArch::serial().write_str("0x");
    crate::exception::write_u64_hex(address.as_u64(), 16);
}

fn write_u64(mut value: u64) {
    if value == 0 {
        arch::CurrentArch::serial().write_byte(b'0');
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
        arch::CurrentArch::serial().write_byte(buffer[len]);
    }
}
