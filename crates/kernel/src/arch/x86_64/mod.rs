use epitaph_boot::BootInfo;

use crate::arch::contract;
use crate::exception::ExceptionKind;

mod boot;
mod cpu;
mod exception;
mod idt;
mod serial;
#[cfg(feature = "zombie-test")]
mod zombie;

pub struct Arch;

const _: () = contract::assert_arch::<Arch>();
#[cfg(feature = "zombie-test")]
const _: () = contract::assert_zombie_arch::<Arch>();

#[unsafe(no_mangle)]
pub extern "C" fn arch_entry(boot_info: *const BootInfo) -> ! {
    contract::boot::arch_entry::<Arch>(boot_info)
}

pub fn classify_exception_vector(vector: u8) -> ExceptionKind {
    contract::exception::classify::<Arch>(vector)
}

pub fn halt() -> ! {
    contract::cpu::halt::<Arch>()
}

pub(crate) fn install_exception_handlers() {
    exception::install()
}

#[cfg(feature = "gdbstub-breakpoint-test")]
pub(crate) fn run_gdbstub_breakpoint_test() -> ! {
    exception::run_breakpoint_test_loop()
}
