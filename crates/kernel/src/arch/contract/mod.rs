pub mod boot;
pub mod cpu;
pub mod exception;
pub mod mmu;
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

pub trait Arch: boot::BootEntry + HasCpu + HasSerial + HasExceptions + HasMmu {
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
}

pub const fn assert_arch<A>()
where
    A: Arch,
{
}
