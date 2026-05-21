#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/aarch64_entry.S"));

use epitaph_boot::BootInfo;

#[cfg(feature = "zombie-test")]
use crate::arch::contract::serial::SerialInput;
use crate::arch::contract::{
    self,
    boot::BootEntry,
    cpu::Cpu,
    exception::{ExceptionClassifier, ExceptionSelfTest},
    serial::Serial,
};
use crate::exception::ExceptionKind;
use crate::kernel_main;

mod serial;
#[cfg(feature = "zombie-test")]
mod zombie;

pub struct Arch;

const _: () = contract::assert_arch::<Arch>();
#[cfg(feature = "zombie-test")]
const _: () = contract::assert_zombie_arch::<Arch>();

const BREAKPOINT_EXCEPTION_CLASS: u8 = 0b111100;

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

impl BootEntry for Arch {
    fn arch_entry(boot_info: *const BootInfo) -> ! {
        kernel_main(boot_info)
    }
}

impl ExceptionSelfTest for Arch {
    fn exception_self_test() -> ! {
        contract::exception::run_self_test::<Self>(
            BREAKPOINT_EXCEPTION_CLASS,
            exception_self_test as *const () as usize,
        )
    }
}

impl ExceptionClassifier for Arch {
    type Code = u8;

    fn classify_exception(exception_class: Self::Code) -> ExceptionKind {
        match exception_class {
            BREAKPOINT_EXCEPTION_CLASS => ExceptionKind::Breakpoint,
            0b100000 | 0b100001 | 0b100100 | 0b100101 => ExceptionKind::PageFault,
            _ => ExceptionKind::Unknown,
        }
    }
}

impl Cpu for Arch {
    fn halt() -> ! {
        loop {
            unsafe {
                core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
            }
        }
    }
}

impl Serial for Arch {
    fn write_byte(byte: u8) {
        serial::write_byte(byte)
    }
}

#[cfg(feature = "zombie-test")]
impl SerialInput for Arch {
    fn read_byte() -> Option<u8> {
        serial::read_byte()
    }
}

#[cfg(feature = "zombie-test")]
impl contract::zombie::Zombie for Arch {
    fn install() {
        zombie::install()
    }

    fn exec(bytes: &[u8]) -> crate::zombie::TrapReply {
        zombie::exec(bytes)
    }
}
