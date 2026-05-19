pub(crate) fn write_str(message: &str) {
    const UART_DR: *mut u32 = 0x0900_0000 as *mut u32;

    for byte in message.bytes() {
        unsafe {
            core::ptr::write_volatile(UART_DR, byte as u32);
        }
    }
}
