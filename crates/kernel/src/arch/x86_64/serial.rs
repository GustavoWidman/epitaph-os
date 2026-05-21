use crate::arch::contract::serial::Serial;

use super::Arch;

const COM1_DATA: u16 = 0x3f8;

impl Serial for Arch {
    fn write_byte(byte: u8) {
        write_byte(byte)
    }
}

fn write_byte(byte: u8) {
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") COM1_DATA,
            in("al") byte,
            options(nomem, nostack, preserves_flags)
        );
    }
}
