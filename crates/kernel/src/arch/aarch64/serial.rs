use crate::arch::contract::serial;

pub struct SerialPort;

const UART_BASE: usize = 0x0900_0000;
const UART_DR: *mut u32 = UART_BASE as *mut u32;
static SERIAL: SerialPort = SerialPort;

pub(super) fn serial() -> &'static SerialPort {
    &SERIAL
}

impl SerialPort {
    pub fn write_byte(&self, byte: u8) {
        <Self as serial::Serial>::write_byte(self, byte)
    }

    pub fn write_str(&self, message: &str) {
        <Self as serial::Serial>::write_str(self, message)
    }
}

impl serial::Serial for SerialPort {
    fn write_byte(&self, byte: u8) {
        unsafe {
            core::ptr::write_volatile(UART_DR, byte as u32);
        }
    }
}
