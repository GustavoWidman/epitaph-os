pub(crate) mod contract;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "x86_64")]
pub mod x86_64;

pub use contract::{
    context::Context,
    cpu::Cpu,
    debug::{Debug, Request as TraceRequest, Shape},
    paging::{Entries, Paging, Reach},
    platform::Platform,
    serial::{Input, Names as SerialNames, Serial},
    user::{SignalDelivery, SignalReturn, TrapFrame as UserFrame, User},
    Arch,
};

#[cfg(target_arch = "aarch64")]
pub type CurrentArch = aarch64::Aarch64;
#[cfg(target_arch = "x86_64")]
pub type CurrentArch = x86_64::X86_64;

pub type TrapFrame = <CurrentArch as User>::TrapFrame;
pub type UserContext = <CurrentArch as User>::UserContext;
pub type Registers = contract::debug::Registers<CurrentArch>;
pub type Breakpoints = <CurrentArch as Debug>::Breakpoints;

#[cfg(all(target_arch = "aarch64", feature = "probe"))]
pub(crate) fn run_probe() -> ! {
    aarch64::run_probe()
}
#[cfg(all(target_arch = "x86_64", feature = "probe"))]
pub(crate) fn run_probe() -> ! {
    x86_64::run_probe()
}
