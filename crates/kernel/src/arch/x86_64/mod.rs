use epitaph_boot::BootInfo;

use crate::arch::contract;

mod boot;
mod cpu;
mod exception;
mod idt;
mod mmu;
mod page_table;
mod serial;

pub struct X86_64;

const _: () = contract::assert_arch::<X86_64>();

impl contract::HasCpu for X86_64 {
    type Cpu = cpu::Cpu;

    fn cpu() -> Self::Cpu {
        cpu::Cpu
    }
}

impl contract::HasSerial for X86_64 {
    type Serial = serial::SerialPort;

    fn serial() -> &'static Self::Serial {
        serial::serial()
    }
}

impl contract::HasExceptions for X86_64 {
    type Exceptions = exception::Exceptions;

    fn exceptions() -> Self::Exceptions {
        exception::Exceptions
    }
}

impl contract::HasMmu for X86_64 {
    type Mmu = mmu::Mmu;

    fn mmu() -> Self::Mmu {
        mmu::Mmu
    }
}

impl contract::HasPageTable for X86_64 {
    type PageTable = page_table::PageTable;

    fn page_table() -> Self::PageTable {
        page_table::PageTable
    }
}

impl contract::Arch for X86_64 {}

#[unsafe(no_mangle)]
pub extern "C" fn arch_entry(boot_info: *const BootInfo) -> ! {
    <X86_64 as contract::boot::BootEntry>::arch_entry(boot_info)
}

#[cfg(feature = "probe")]
pub(crate) fn run_probe() -> ! {
    exception::run_probe_loop()
}
