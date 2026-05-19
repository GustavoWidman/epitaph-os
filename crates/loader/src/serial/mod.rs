pub(crate) const HELLO_MESSAGE: &str = "Epitaph loader hello from UEFI\r\n";

pub(crate) fn write_str(message: &str) {
    for byte in message.bytes() {
        unsafe { write_byte(byte) };
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn write_byte(byte: u8) {
    core::arch::asm!(
        "out dx, al",
        in("dx") 0x3f8_u16,
        in("al") byte,
        options(nomem, nostack, preserves_flags)
    );
}

#[cfg(target_arch = "aarch64")]
unsafe fn write_byte(byte: u8) {
    const UART_DR: *mut u32 = 0x0900_0000 as *mut u32;
    core::ptr::write_volatile(UART_DR, byte as u32);
}
