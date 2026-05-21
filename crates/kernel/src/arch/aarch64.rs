#[cfg(not(test))]
core::arch::global_asm!(include_str!("../asm/aarch64_entry.S"));

use epitaph_boot::BootInfo;

use crate::arch::contract::{
    self,
    boot::BootEntry,
    cpu::Cpu,
    exception::{ExceptionClassifier, ExceptionSelfTest},
};
use crate::exception::ExceptionKind;
use crate::kernel_main;

pub struct Arch;

const _: () = contract::assert_arch::<Arch>();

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

pub(crate) mod serial {
    const UART_BASE: usize = 0x0900_0000;
    const UART_DR: *mut u32 = UART_BASE as *mut u32;
    #[cfg(feature = "zombie-test")]
    const UART_FR: *const u32 = (UART_BASE + 0x18) as *const u32;
    #[cfg(feature = "zombie-test")]
    const UART_FR_RXFE: u32 = 1 << 4;

    pub(crate) fn write_str(message: &str) {
        for byte in message.bytes() {
            write_byte(byte);
        }
    }

    pub(crate) fn write_byte(byte: u8) {
        unsafe {
            core::ptr::write_volatile(UART_DR, byte as u32);
        }
    }

    #[cfg(feature = "zombie-test")]
    pub(crate) fn read_byte() -> Option<u8> {
        let flags = unsafe { core::ptr::read_volatile(UART_FR) };
        if flags & UART_FR_RXFE != 0 {
            return None;
        }

        Some(unsafe { core::ptr::read_volatile(UART_DR) as u8 })
    }
}

#[cfg(feature = "zombie-test")]
pub(crate) mod zombie {
    pub(crate) fn install() {}

    pub(crate) fn exec(_bytes: &[u8]) -> crate::zombie::TrapReply {
        crate::zombie::TrapReply::new(3, crate::exception::ExceptionKind::Unknown, 0, None, 0)
    }
}
