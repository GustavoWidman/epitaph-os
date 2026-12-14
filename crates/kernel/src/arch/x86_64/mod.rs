#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_entry.asm"));

use crate::arch::contract;

mod cpu;
mod exception;
mod gdt;
mod idt;
mod paging;
mod serial;

pub struct X86_64;

const _: () = contract::assert_arch::<X86_64>();

impl contract::HasCpu for X86_64 {
    type Cpu = cpu::Cpu;

    fn cpu() -> Self::Cpu {
        cpu::Cpu
    }
}

impl contract::HasSerial for X86_64 {
    type Serial = serial::SerialPort;

    fn serial() -> &'static Self::Serial {
        serial::serial()
    }
}

impl contract::HasExceptions for X86_64 {
    type Exceptions = exception::Exceptions;

    fn exceptions() -> Self::Exceptions {
        exception::Exceptions
    }
}

impl contract::Arch for X86_64 {}

#[cfg(feature = "probe")]
pub(crate) fn run_probe() -> ! {
    exception::run_probe_loop()
}
