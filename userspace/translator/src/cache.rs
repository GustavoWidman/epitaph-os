//! Publish new A64 instructions to the executing core.

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
pub(crate) fn synchronize(addr: usize, len: usize) {
    unsafe extern "C" {
        fn sys_icache_invalidate(start: *mut std::ffi::c_void, len: usize);
    }
    // SAFETY: The text owner has exclusive access to this range.
    unsafe { sys_icache_invalidate(addr as *mut _, len) }
}

#[cfg(all(target_arch = "aarch64", not(target_os = "macos")))]
pub(crate) fn synchronize(addr: usize, len: usize) {
    use std::arch::asm;
    // SAFETY: Cache maintenance covers only the new mapping. CTR_EL0
    // gives log2 of the minimum line sizes in words. Complete the data
    // clean before invalidating instructions, then refetch on this CPU.
    unsafe {
        let ctr: u64;
        asm!("mrs {}, ctr_el0",out(reg) ctr,options(nostack));
        for p in (addr..addr + len).step_by(4 << ((ctr >> 16) & 15)) {
            asm!("dc cvau, {}",in(reg)p,options(nostack))
        }
        asm!("dsb ish", options(nostack));
        for p in (addr..addr + len).step_by(4 << (ctr & 15)) {
            asm!("ic ivau, {}",in(reg)p,options(nostack))
        }
        asm!("dsb ish", "isb", options(nostack));
    }
}
