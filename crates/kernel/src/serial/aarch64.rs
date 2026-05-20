pub(crate) fn write_str(message: &str) {
    for byte in message.bytes() {
        write_byte(byte);
    }
}

pub(crate) fn write_byte(byte: u8) {
    const UART_DR: *mut u32 = 0x0900_0000 as *mut u32;

    unsafe {
        core::ptr::write_volatile(UART_DR, byte as u32);
    }
}
