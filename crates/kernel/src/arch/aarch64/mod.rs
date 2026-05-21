use epitaph_boot::BootInfo;

use crate::arch::contract;
use crate::exception::ExceptionKind;

mod boot;
mod cpu;
mod exception;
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

pub fn exception_self_test() -> ! {
    contract::exception::exception_self_test::<Arch>()
}

pub fn classify_exception_class(exception_class: u8) -> ExceptionKind {
    contract::exception::classify::<Arch>(exception_class)
}

pub fn halt() -> ! {
    contract::cpu::halt::<Arch>()
}
