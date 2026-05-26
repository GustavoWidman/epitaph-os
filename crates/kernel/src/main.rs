#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

#[cfg(not(test))]
use core::panic::PanicInfo;

#[cfg(not(test))]
use kernel::{
    self as _,
    arch::Arch,
    memory::allocation_context::{self, AllocationContext},
};

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _context = allocation_context::enter(AllocationContext::PanicOrHalt);
    kernel::arch::CurrentArch::cpu().halt()
}
