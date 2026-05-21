use crate::arch::contract::serial::Serial;
#[cfg(feature = "zombie-test")]
use crate::arch::contract::serial::SerialInput;

use super::Arch;

const UART_BASE: usize = 0x0900_0000;
const UART_DR: *mut u32 = UART_BASE as *mut u32;
#[cfg(feature = "zombie-test")]
const UART_FR: *const u32 = (UART_BASE + 0x18) as *const u32;
#[cfg(feature = "zombie-test")]
const UART_FR_RXFE: u32 = 1 << 4;

impl Serial for Arch {
    fn write_byte(byte: u8) {
        write_byte(byte)
    }
}

#[cfg(feature = "zombie-test")]
impl SerialInput for Arch {
    fn read_byte() -> Option<u8> {
        read_byte()
    }
}

fn write_byte(byte: u8) {
    unsafe {
        core::ptr::write_volatile(UART_DR, byte as u32);
    }
}

#[cfg(feature = "zombie-test")]
fn read_byte() -> Option<u8> {
    let flags = unsafe { core::ptr::read_volatile(UART_FR) };
    if flags & UART_FR_RXFE != 0 {
        return None;
    }

    Some(unsafe { core::ptr::read_volatile(UART_DR) as u8 })
}
