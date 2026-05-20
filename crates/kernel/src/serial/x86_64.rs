pub(crate) fn write_str(message: &str) {
    for byte in message.bytes() {
        write_byte(byte);
    }
}

pub(crate) fn write_byte(byte: u8) {
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") 0x3f8_u16,
            in("al") byte,
            options(nomem, nostack, preserves_flags)
        );
    }
}
