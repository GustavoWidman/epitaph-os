use crate::arch::contract::serial::Serial;

use super::Arch;

const UART_BASE: usize = 0x0900_0000;
const UART_DR: *mut u32 = UART_BASE as *mut u32;

impl Serial for Arch {
    fn write_byte(byte: u8) {
        write_byte(byte)
    }
}

fn write_byte(byte: u8) {
    unsafe {
        core::ptr::write_volatile(UART_DR, byte as u32);
    }
}
