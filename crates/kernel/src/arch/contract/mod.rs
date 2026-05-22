pub mod boot;
pub mod cpu;
pub mod exception;
pub mod mmu;
pub mod serial;

pub trait Arch: boot::BootEntry {
    type Cpu: cpu::Cpu;
    type Serial: serial::Serial + 'static;
    type Exceptions: exception::Exceptions;
    type Mmu: mmu::Mmu;

    fn cpu() -> Self::Cpu;
    fn serial() -> &'static Self::Serial;
    fn exceptions() -> Self::Exceptions;
    fn mmu() -> Self::Mmu;
}

pub const fn assert_arch<A>()
where
    A: Arch,
{
}
