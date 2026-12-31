#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_entry.asm"));
#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_memory.asm"));

use crate::arch::contract;

mod apic;
mod bases;
mod chipset;
mod clock;
mod context;
mod control;
mod cpu;
mod debug;
mod exception;
pub(crate) mod firmware;
mod fpu;
mod gdt;
pub mod heat;
pub(crate) mod i8042;
mod idt;
pub mod kexec;
mod kvm;
pub(crate) mod leaks;
mod machine_check;
pub(crate) mod microcode;
pub(crate) mod nmi;
mod paging;
mod platform;
mod random;
mod serial;
mod signal;
mod smp;
#[cfg(feature = "kvm")]
pub(crate) mod svm;
pub mod uaccess;
mod user;
pub(crate) mod vmgenid;

pub(crate) use chipset::Chipset;
pub use gdt::{USER_CODE_SELECTOR, USER_DATA_SELECTOR};
pub use user::{TrapFrame, UserContext};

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

#[cfg(feature = "ktest")]
pub(crate) fn run_probe() -> ! {
    exception::run_probe_loop()
}
