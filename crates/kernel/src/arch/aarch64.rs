use crate::kernel_main;

#[unsafe(no_mangle)]
pub extern "C" fn arch_entry() -> ! {
    kernel_main()
}

pub fn halt() -> ! {
    loop {
        unsafe {
            core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
        }
    }
}
