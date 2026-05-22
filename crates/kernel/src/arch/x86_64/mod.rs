use epitaph_boot::BootInfo;

use crate::arch::contract;

mod boot;
mod cpu;
mod exception;
mod idt;
mod serial;

pub struct Arch;

const _: () = contract::assert_arch::<Arch>();

impl Arch {
    pub fn cpu() -> cpu::Cpu {
        <Self as contract::Arch>::cpu()
    }

    pub fn serial() -> &'static serial::SerialPort {
        <Self as contract::Arch>::serial()
    }

    pub fn exceptions() -> exception::Exceptions {
        <Self as contract::Arch>::exceptions()
    }
}

impl contract::Arch for Arch {
    type Cpu = cpu::Cpu;
    type Serial = serial::SerialPort;
    type Exceptions = exception::Exceptions;

    fn cpu() -> Self::Cpu {
        cpu::Cpu
    }

    fn serial() -> &'static Self::Serial {
        serial::serial()
    }

    fn exceptions() -> Self::Exceptions {
        exception::Exceptions
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn arch_entry(boot_info: *const BootInfo) -> ! {
    <Arch as contract::boot::BootEntry>::arch_entry(boot_info)
}

#[cfg(feature = "gdbstub-breakpoint-test")]
pub(crate) fn run_gdbstub_breakpoint_test() -> ! {
    exception::run_breakpoint_test_loop()
}
