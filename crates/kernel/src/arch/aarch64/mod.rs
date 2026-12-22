#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/aarch64_entry.S"));
#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/aarch64_memory.S"));

use crate::arch::contract;

mod context;
pub(crate) mod control;
mod cpu;
mod debug;
mod exception;
pub(crate) mod features;
pub(crate) mod firmware;
mod gic;
mod gicv2m;
mod its;
pub mod kexec;
mod paging;
mod pl011;
mod platform;
mod random;
mod serial;
mod signal;
mod smp;
#[cfg(feature = "ktest")]
pub(crate) mod test;
mod timer;
pub mod uaccess;
mod user;

pub use user::{TrapFrame, UserContext};

pub struct Aarch64;

const _: () = contract::assert_arch::<Aarch64>();

impl contract::HasCpu for Aarch64 {
    type Cpu = cpu::Cpu;

    fn cpu() -> Self::Cpu {
        cpu::Cpu
    }
}

impl contract::HasSerial for Aarch64 {
    type Serial = serial::SerialPort;

    fn serial() -> &'static Self::Serial {
        serial::serial()
    }
}

impl contract::HasExceptions for Aarch64 {
    type Exceptions = exception::Exceptions;

    fn exceptions() -> Self::Exceptions {
        exception::Exceptions
    }
}

impl contract::Arch for Aarch64 {}

#[cfg(feature = "ktest")]
pub(crate) fn run_probe() -> ! {
    exception::run_probe_loop()
}
