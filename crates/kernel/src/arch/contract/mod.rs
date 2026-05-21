pub mod boot;
pub mod cpu;
pub mod exception;
pub mod serial;

pub const fn assert_arch<A>()
where
    A: boot::BootEntry + cpu::Cpu + exception::ExceptionClassifier + serial::Serial,
{
}
