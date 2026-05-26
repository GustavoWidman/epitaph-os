pub mod boot;
pub mod cpu;
pub mod exception;
pub mod mmu;
pub mod page_table;
pub mod serial;

pub trait HasCpu {
    type Cpu: cpu::Cpu;

    fn cpu() -> Self::Cpu;
}

pub trait HasSerial {
    type Serial: serial::Serial + 'static;

    fn serial() -> &'static Self::Serial;
}

pub trait HasExceptions {
    type Exceptions: exception::Exceptions;

    fn exceptions() -> Self::Exceptions;
}

pub trait HasMmu {
    type Mmu: mmu::Mmu;

    fn mmu() -> Self::Mmu;
}

pub trait HasPageTable {
    type PageTable: page_table::PageTable;

    fn page_table() -> Self::PageTable;
}

pub trait Arch:
    boot::BootEntry + HasCpu + HasSerial + HasExceptions + HasMmu + HasPageTable
{
    fn cpu() -> Self::Cpu {
        <Self as HasCpu>::cpu()
    }

    fn serial() -> &'static Self::Serial {
        <Self as HasSerial>::serial()
    }

    fn exceptions() -> Self::Exceptions {
        <Self as HasExceptions>::exceptions()
    }

    fn mmu() -> Self::Mmu {
        <Self as HasMmu>::mmu()
    }

    fn page_table() -> Self::PageTable {
        <Self as HasPageTable>::page_table()
    }
}

pub const fn assert_arch<A>()
where
    A: Arch,
{
}
