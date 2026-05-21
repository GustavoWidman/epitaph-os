pub mod boot;
pub mod cpu;
pub mod exception;
pub mod serial;
#[cfg(feature = "zombie-test")]
pub(crate) mod zombie;

pub const fn assert_arch<A>()
where
    A: boot::BootEntry
        + cpu::Cpu
        + exception::ExceptionClassifier
        + exception::ExceptionSelfTest
        + serial::Serial,
{
}

#[cfg(feature = "zombie-test")]
pub(crate) const fn assert_zombie_arch<A>()
where
    A: serial::SerialInput + zombie::Zombie,
{
}
