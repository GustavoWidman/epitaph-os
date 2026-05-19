#![no_std]

pub mod arch;
pub mod serial;

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    arch::halt()
}

#[unsafe(no_mangle)]
pub extern "C" fn kernel_main() -> ! {
    serial::write_str("Epitaph kernel entered\r\n");
    arch::halt()
}
