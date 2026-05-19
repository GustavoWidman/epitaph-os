pub(crate) fn write_str(message: &str) {
    for byte in message.bytes() {
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") 0x3f8_u16,
                in("al") byte,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
}
