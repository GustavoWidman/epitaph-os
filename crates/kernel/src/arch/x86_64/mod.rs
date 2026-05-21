#[cfg(not(test))]
core::arch::global_asm!(include_str!("../../asm/x86_64_entry.asm"));
#[cfg(all(not(test), feature = "zombie-test"))]
core::arch::global_asm!(include_str!("../../asm/x86_64_zombie.asm"));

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

const BREAKPOINT_VECTOR: u8 = 3;

#[unsafe(no_mangle)]
pub extern "C" fn arch_entry(boot_info: *const BootInfo) -> ! {
    contract::boot::arch_entry::<Arch>(boot_info)
}

pub fn exception_self_test() -> ! {
    contract::exception::exception_self_test::<Arch>()
}

pub fn classify_exception_vector(vector: u8) -> ExceptionKind {
    contract::exception::classify::<Arch>(vector)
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
            BREAKPOINT_VECTOR,
            exception_self_test as *const () as usize,
        )
    }
}

impl ExceptionClassifier for Arch {
    type Code = u8;

    fn classify_exception(vector: Self::Code) -> ExceptionKind {
        match vector {
            BREAKPOINT_VECTOR => ExceptionKind::Breakpoint,
            14 => ExceptionKind::PageFault,
            6 => ExceptionKind::UndefinedInstruction,
            13 => ExceptionKind::GeneralProtection,
            8 => ExceptionKind::DoubleFault,
            _ => ExceptionKind::Unknown,
        }
    }
}

impl Cpu for Arch {
    fn halt() -> ! {
        loop {
            unsafe {
                core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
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
