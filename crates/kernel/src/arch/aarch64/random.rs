//! The CPU's random number generator, FEAT_RNG.

use core::{
    arch::asm,
    sync::atomic::{AtomicU8, Ordering},
};

/// Fills `bytes` as [`Platform::hardware_random`] says.
///
/// [`Platform::hardware_random`]: crate::arch::Platform::hardware_random
pub(super) fn fill(bytes: &mut [u8]) -> bool {
    if !present() {
        return false;
    }
    for word in bytes.as_chunks_mut().0 {
        let Some(random) = reseeded() else {
            bytes.fill(0);
            return false;
        };
        *word = random.to_ne_bytes();
    }
    true
}

/// Whether the CPU has the generator. A hypervisor may trap the read of the
/// feature register, so it happens once.
fn present() -> bool {
    const UNKNOWN: u8 = 2;
    static PRESENT: AtomicU8 = AtomicU8::new(UNKNOWN);
    let known = PRESENT.load(Ordering::Relaxed);
    if known != UNKNOWN {
        return known != 0;
    }
    let isar0: u64;
    unsafe {
        asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack, preserves_flags))
    };
    let present = (isar0 >> 60) & 0xf != 0;
    PRESENT.store(u8::from(present), Ordering::Relaxed);
    present
}

/// RNDRRS, which reseeds the generator first, or RNDR where that keeps
/// failing.
fn reseeded() -> Option<u64> {
    const ATTEMPTS: usize = 10;
    // Both by their encodings, so that the assembler needs no `rand`
    // feature. They set Z on failure.
    let rndrrs = || {
        let (value, failed): (u64, u64);
        unsafe {
            asm!("mrs {}, s3_3_c2_c4_1", "cset {}, eq", out(reg) value, out(reg) failed, options(nomem, nostack))
        };
        (failed == 0).then_some(value)
    };
    let rndr = || {
        let (value, failed): (u64, u64);
        unsafe {
            asm!("mrs {}, s3_3_c2_c4_0", "cset {}, eq", out(reg) value, out(reg) failed, options(nomem, nostack))
        };
        (failed == 0).then_some(value)
    };
    (0..ATTEMPTS)
        .find_map(|_| rndrrs())
        .or_else(|| (0..ATTEMPTS).find_map(|_| rndr()))
}
