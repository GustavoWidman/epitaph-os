pub mod boot;
pub mod cpu;
pub mod exception;
pub mod serial;

pub trait Arch: boot::BootEntry {
    type Cpu: cpu::Cpu;
    type Serial: serial::Serial + 'static;
    type Exceptions: exception::Exceptions;

    fn cpu() -> Self::Cpu;
    fn serial() -> &'static Self::Serial;
    fn exceptions() -> Self::Exceptions;
}

pub const fn assert_arch<A>()
where
    A: Arch,
{
}
