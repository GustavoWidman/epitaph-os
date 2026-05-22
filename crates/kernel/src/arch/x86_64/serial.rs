use crate::arch::contract::serial;

pub struct SerialPort;

const COM1_DATA: u16 = 0x3f8;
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
            core::arch::asm!(
                "out dx, al",
                in("dx") COM1_DATA,
                in("al") byte,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
}
