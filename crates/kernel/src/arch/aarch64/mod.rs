use epitaph_boot::BootInfo;

use crate::arch::contract;

mod boot;
mod cpu;
mod exception;
mod mmu;
mod page_table;
mod serial;

pub struct Aarch64;

const _: () = contract::assert_arch::<Aarch64>();

impl contract::HasCpu for Aarch64 {
    type Cpu = cpu::Cpu;

    fn cpu() -> Self::Cpu {
        cpu::Cpu
    }
}

impl contract::HasSerial for Aarch64 {
    type Serial = serial::SerialPort;

    fn serial() -> &'static Self::Serial {
        serial::serial()
    }
}

impl contract::HasExceptions for Aarch64 {
    type Exceptions = exception::Exceptions;

    fn exceptions() -> Self::Exceptions {
        exception::Exceptions
    }
}

impl contract::HasMmu for Aarch64 {
    type Mmu = mmu::Mmu;

    fn mmu() -> Self::Mmu {
        mmu::Mmu
    }
}

impl contract::HasPageTable for Aarch64 {
    type PageTable = page_table::PageTable;

    fn page_table() -> Self::PageTable {
        page_table::PageTable
    }
}

impl contract::Arch for Aarch64 {}

#[unsafe(no_mangle)]
pub extern "C" fn arch_entry(boot_info: *const BootInfo) -> ! {
    <Aarch64 as contract::boot::BootEntry>::arch_entry(boot_info)
}

#[cfg(feature = "probe")]
pub(crate) fn run_probe() -> ! {
    exception::run_probe_loop()
}
