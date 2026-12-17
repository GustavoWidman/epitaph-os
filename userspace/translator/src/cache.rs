//! Publish new A64 instructions to the executing core.

#[cfg(target_arch = "aarch64")]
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
        // IDC and DIC advertise coherence at the point of unification.
        // Even with coherent caches the stores must complete before fetch.
        if ctr & (1 << 28) == 0 {
            for p in ((write & !(data - 1))..write + len).step_by(data) {
                asm!("dc cvau, {}",in(reg)p,options(nostack))
            }
        }
        asm!("dsb ish", options(nostack));
        if ctr & (1 << 29) == 0 {
            for p in ((execute & !(instruction - 1))..execute + len).step_by(instruction) {
                asm!("ic ivau, {}",in(reg)p,options(nostack))
            }
            asm!("dsb ish", options(nostack));
        }
        asm!("isb", options(nostack));
    }
}
