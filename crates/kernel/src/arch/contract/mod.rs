pub mod boot;
pub mod cpu;
pub mod exception;

pub const fn assert_arch<A>()
where
    A: boot::BootEntry + cpu::Cpu + exception::ExceptionClassifier + exception::ExceptionSelfTest,
{
}
