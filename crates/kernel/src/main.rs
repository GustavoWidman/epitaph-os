#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(not(test))]
use core::panic::PanicInfo;

#[cfg(not(test))]
use kernel as _;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    kernel::arch::halt()
}

#[cfg(all(not(test), target_arch = "x86_64"))]
core::arch::global_asm!(include_str!("asm/x86_64_entry.asm"));
#[cfg(all(not(test), target_arch = "x86_64", feature = "zombie-test"))]
core::arch::global_asm!(include_str!("asm/x86_64_zombie.asm"));
#[cfg(all(not(test), target_arch = "aarch64"))]
core::arch::global_asm!(include_str!("asm/aarch64_entry.S"));
