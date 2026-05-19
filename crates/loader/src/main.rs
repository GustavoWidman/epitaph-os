#![cfg_attr(target_os = "uefi", no_main)]
#![cfg_attr(target_os = "uefi", no_std)]

#[cfg(target_os = "uefi")]
use uefi::{entry, println, Status};

#[cfg(target_os = "uefi")]
const HELLO_MESSAGE: &str = "Epitaph loader hello from UEFI\r\n";

#[cfg(target_os = "uefi")]
#[entry]
fn main() -> Status {
    println!("Epitaph loader hello from UEFI");
    write_serial(HELLO_MESSAGE);

    loop {
        core::hint::spin_loop();
    }
}

#[cfg(not(target_os = "uefi"))]
fn main() {
    panic!("loader must be built for a UEFI target");
}

#[cfg(target_os = "uefi")]
fn write_serial(message: &str) {
    for byte in message.bytes() {
        unsafe { serial_write_byte(byte) };
    }
}

#[cfg(all(target_os = "uefi", target_arch = "x86_64"))]
unsafe fn serial_write_byte(byte: u8) {
    core::arch::asm!("out dx, al", in("dx") 0x3f8_u16, in("al") byte, options(nomem, nostack, preserves_flags));
}

#[cfg(all(target_os = "uefi", target_arch = "aarch64"))]
unsafe fn serial_write_byte(byte: u8) {
    const UART_DR: *mut u32 = 0x0900_0000 as *mut u32;
    core::ptr::write_volatile(UART_DR, byte as u32);
}
