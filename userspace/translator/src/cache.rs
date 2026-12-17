//! Publish new A64 instructions to the executing core.

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
pub(crate) fn publish(write: usize, execute: usize, len: usize) {
    debug_assert_eq!(write, execute);
    unsafe extern "C" {
        fn sys_icache_invalidate(start: *mut std::ffi::c_void, len: usize);
    }
    // SAFETY: The text owner has exclusive access to this range.
    unsafe { sys_icache_invalidate(execute as *mut _, len) }
}

#[cfg(all(target_arch = "aarch64", not(target_os = "macos")))]
pub(crate) fn publish(write: usize, execute: usize, len: usize) {
    use core::arch::asm;
    // SAFETY: Cache maintenance covers only the new mapping. CTR_EL0
    // gives log2 of the minimum line sizes in words. Complete the data
    // clean before invalidating instructions, then refetch on this CPU.
    unsafe {
        let ctr: u64;
        asm!("mrs {}, ctr_el0",out(reg) ctr,options(nostack));
        let data = 4usize << ((ctr >> 16) & 15);
        let instruction = 4usize << (ctr & 15);
        for p in ((write & !(data - 1))..write + len).step_by(data) {
            asm!("dc cvau, {}",in(reg)p,options(nostack))
        }
        asm!("dsb ish", options(nostack));
        for p in ((execute & !(instruction - 1))..execute + len).step_by(instruction) {
            asm!("ic ivau, {}",in(reg)p,options(nostack))
        }
        asm!("dsb ish", "isb", options(nostack));
    }
}
