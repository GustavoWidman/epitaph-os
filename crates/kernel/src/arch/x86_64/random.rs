//! The CPU's random number generator, `RDSEED` and `RDRAND`.

use core::{
    arch::{asm, x86_64::__cpuid},
    sync::atomic::{AtomicU8, Ordering},
};

const RDRAND: u8 = 1 << 0;
const RDSEED: u8 = 1 << 1;

/// Fills `bytes` as [`Platform::hardware_random`] says.
///
/// [`Platform::hardware_random`]: crate::arch::Platform::hardware_random
pub(super) fn fill(bytes: &mut [u8]) -> bool {
    let has = features();
    let words = bytes.as_chunks_mut().0;
    for word in &mut *words {
        match next(has) {
            Some(random) => *word = random.to_ne_bytes(),
            None => {
                bytes.fill(0);
                return false;
            }
        }
    }
    // Some CPUs have come out of suspend or of the factory with an `RDRAND`
    // that succeeds with the same value forever.
    words.windows(2).any(|pair| pair[0] != pair[1])
}

/// Which of the instructions the CPU has. A hypervisor traps `CPUID`, so it
/// runs once.
fn features() -> u8 {
    const KNOWN: u8 = 1 << 7;
    const CPUID_1_ECX_RDRAND: u32 = 1 << 30;
    const CPUID_7_EBX_RDSEED: u32 = 1 << 18;
    static FEATURES: AtomicU8 = AtomicU8::new(0);
    let known = FEATURES.load(Ordering::Relaxed);
    if known != 0 {
        return known;
    }
    let mut features = KNOWN;
    if __cpuid(1).ecx & CPUID_1_ECX_RDRAND != 0 {
        features |= RDRAND;
    }
    if __cpuid(0).eax >= 7 && __cpuid(7).ebx & CPUID_7_EBX_RDSEED != 0 {
        features |= RDSEED;
    }
    FEATURES.store(features, Ordering::Relaxed);
    features
}

/// A word of `RDSEED`, or of `RDRAND` where that is missing or runs dry,
/// as it does when several CPUs draw from it.
fn next(has: u8) -> Option<u64> {
    const ATTEMPTS: usize = 10;
    let rdseed = || {
        let (value, ok): (u64, u8);
        unsafe {
            asm!("rdseed {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack))
        };
        (ok != 0).then_some(value)
    };
    let rdrand = || {
        let (value, ok): (u64, u8);
        unsafe {
            asm!("rdrand {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack))
        };
        (ok != 0).then_some(value)
    };
    let mut attempts = 0..ATTEMPTS;
    let seed = (has & RDSEED != 0).then(|| attempts.find_map(|_| rdseed()));
    seed.flatten().or_else(|| {
        let word = (has & RDRAND != 0).then(|| (0..ATTEMPTS).find_map(|_| rdrand()));
        word.flatten()
    })
}
