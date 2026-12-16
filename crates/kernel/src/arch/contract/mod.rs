pub mod context;
pub mod cpu;
pub mod debug;
pub mod exception;
pub mod paging;
pub mod platform;
pub mod serial;
pub mod user;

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

pub trait Arch:
    HasCpu
    + HasSerial
    + HasExceptions
    + paging::Paging
    + context::Context
    + platform::Platform
    + user::User
    + debug::Debug
{
    const SERIAL: serial::Names = <Self::Serial as serial::Serial>::NAMES;

    fn cpu() -> Self::Cpu {
        <Self as HasCpu>::cpu()
    }

    fn serial() -> &'static Self::Serial {
        <Self as HasSerial>::serial()
    }

    fn exceptions() -> Self::Exceptions {
        <Self as HasExceptions>::exceptions()
    }
}

pub const fn assert_arch<A>()
where
    A: Arch,
{
}
