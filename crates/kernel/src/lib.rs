#![no_std]

pub mod arch;
pub mod exception;
pub mod memory;
pub mod sync;

use epitaph_boot::{BootInfo, BOOT_INFO_VERSION};

use crate::{
    arch::contract::mmu::TranslationState,
    memory::{
        physical::{AllocateError, InitError, PhysicalAddress},
        pmm::{self, GlobalInitError, PhysicalMemory},
    },
};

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
            report_mmu();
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
    let physical_memory = match pmm::init(boot_info) {
        Ok(physical_memory) => physical_memory,
        Err(GlobalInitError::AlreadyInitialized) => match pmm::global() {
            Some(physical_memory) => physical_memory,
            None => {
                arch::Arch::serial().write_str("Epitaph pmm init=err kind=not-initialized\r\n");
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

    arch::Arch::serial().write_str("Epitaph pmm ranges=");
    write_usize(physical_memory.range_count());
    arch::Arch::serial().write_str(" pages=");
    write_usize(pages);
    arch::Arch::serial().write_str("\r\n");

    run_pmm_smoke(physical_memory);
}

fn run_pmm_smoke(physical_memory: PhysicalMemory) {
    let before_pages = match physical_memory.available_pages() {
        Ok(pages) => pages,
        Err(err) => {
            write_pmm_init_error(err);
            return;
        }
    };

    let first = match smoke_allocate(physical_memory) {
        Some(page) => page,
        None => return,
    };
    let second = match smoke_allocate(physical_memory) {
        Some(page) => page,
        None => {
            let _ = physical_memory.free(first);
            arch::Arch::serial().write_str("Epitaph pmm smoke free=err\r\n");
            return;
        }
    };

    let free_second_ok = physical_memory.free(second).is_ok();
    let free_first_ok = physical_memory.free(first).is_ok();
    if !free_second_ok || !free_first_ok {
        arch::Arch::serial().write_str("Epitaph pmm smoke free=err\r\n");
        return;
    }

    let verify_first = match smoke_allocate(physical_memory) {
        Some(page) => page,
        None => return,
    };
    let verify_second = match smoke_allocate(physical_memory) {
        Some(page) => page,
        None => {
            let _ = physical_memory.free(verify_first);
            arch::Arch::serial().write_str("Epitaph pmm smoke free=err\r\n");
            return;
        }
    };

    let order_ok = verify_first == first && verify_second == second;
    let cleanup_second_ok = physical_memory.free(verify_second).is_ok();
    let cleanup_first_ok = physical_memory.free(verify_first).is_ok();
    let cleanup_ok = cleanup_second_ok
        && cleanup_first_ok
        && matches!(physical_memory.available_pages(), Ok(pages) if pages == before_pages);

    if order_ok && cleanup_ok {
        arch::Arch::serial().write_str("Epitaph pmm smoke free=ok\r\n");
    } else {
        arch::Arch::serial().write_str("Epitaph pmm smoke free=err\r\n");
    }
}

fn report_mmu() {
    let state = arch::Arch::mmu().translation_state();

    arch::Arch::serial().write_str("Epitaph mmu enabled=");
    write_bool(state.enabled);
    arch::Arch::serial().write_str(" root=");
    match state.root_table {
        Some(root_table) => write_physical_address(root_table),
        None => arch::Arch::serial().write_str("none"),
    }
    arch::Arch::serial().write_str("\r\n");

    if has_active_translation(state) {
        arch::Arch::serial().write_str("Epitaph mmu smoke introspect=ok\r\n");
    }
}

fn has_active_translation(state: TranslationState) -> bool {
    match state.root_table {
        Some(root_table) => {
            state.enabled
                && root_table.as_u64() != 0
                && root_table.as_u64() % memory::physical::PAGE_SIZE as u64 == 0
        }
        None => false,
    }
}

fn smoke_allocate(physical_memory: PhysicalMemory) -> Option<memory::physical::PhysicalAddress> {
    match physical_memory.allocate_one() {
        Ok(Some(page)) => Some(page),
        Ok(None) => {
            arch::Arch::serial().write_str("Epitaph pmm smoke free=err\r\n");
            None
        }
        Err(err) => {
            write_pmm_allocate_error(err);
            None
        }
    }
}

fn write_pmm_allocate_error(err: AllocateError) {
    arch::Arch::serial().write_str("Epitaph pmm alloc=err kind=");
    let label = match err {
        AllocateError::TrackingCapacityExceeded => "tracking-capacity-exceeded",
    };
    arch::Arch::serial().write_str(label);
    arch::Arch::serial().write_str("\r\n");
}

fn write_pmm_global_init_error(err: GlobalInitError) {
    arch::Arch::serial().write_str("Epitaph pmm init=err kind=");
    let label = match err {
        GlobalInitError::AlreadyInitialized => "already-initialized",
        GlobalInitError::InvalidMemoryMap => "invalid-memory-map",
        GlobalInitError::AddressOverflow => "address-overflow",
        GlobalInitError::TooManyRanges => "too-many-ranges",
    };
    arch::Arch::serial().write_str(label);
    arch::Arch::serial().write_str("\r\n");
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

fn write_bool(value: bool) {
    arch::Arch::serial().write_str(if value { "true" } else { "false" });
}

fn write_physical_address(address: PhysicalAddress) {
    arch::Arch::serial().write_str("0x");
    crate::exception::write_u64_hex(address.as_u64(), 16);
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
