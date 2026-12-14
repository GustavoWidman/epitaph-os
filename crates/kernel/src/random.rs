//! Kernel random bytes: the CPU's generator (`RDRAND`, `RNDR`) when it has
//! one, otherwise SplitMix64 over a state the cycle counter keeps stirring.
//! Good enough for `AT_RANDOM` and address randomization, not for keys.

use core::sync::atomic::{AtomicU64, Ordering};

static STATE: AtomicU64 = AtomicU64::new(0);

pub fn fill(bytes: &mut [u8]) {
    for chunk in bytes.chunks_mut(8) {
        let value = hardware_random().unwrap_or_else(mixed_clock);
        chunk.copy_from_slice(&value.to_le_bytes()[..chunk.len()]);
    }
}

fn mixed_clock() -> u64 {
    const GOLDEN: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut z = STATE
        .fetch_add(GOLDEN ^ cycle_counter(), Ordering::Relaxed)
        .wrapping_add(GOLDEN);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(target_arch = "x86_64")]
fn hardware_random() -> Option<u64> {
    use core::arch::{asm, x86_64::__cpuid};

    const CPUID_1_ECX_RDRAND: u32 = 1 << 30;
    if __cpuid(1).ecx & CPUID_1_ECX_RDRAND == 0 {
        return None;
    }
    for _ in 0..10 {
        let (value, ok): (u64, u8);
        unsafe {
            asm!("rdrand {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack))
        };
        if ok != 0 {
            return Some(value);
        }
    }
    None
}

#[cfg(target_arch = "x86_64")]
fn cycle_counter() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

#[cfg(target_arch = "aarch64")]
fn hardware_random() -> Option<u64> {
    use core::arch::asm;

    let isar0: u64;
    unsafe {
        asm!("mrs {}, id_aa64isar0_el1", out(reg) isar0, options(nomem, nostack, preserves_flags))
    };
    if (isar0 >> 60) & 0xf == 0 {
        return None;
    }
    // RNDR, by its encoding so that the assembler needs no `rand` feature.
    // It clears NZCV on success and sets Z on failure.
    let (value, failed): (u64, u64);
    unsafe {
        asm!("mrs {}, s3_3_c2_c4_0", "cset {}, eq", out(reg) value, out(reg) failed, options(nomem, nostack))
    };
    (failed == 0).then_some(value)
}

#[cfg(target_arch = "aarch64")]
fn cycle_counter() -> u64 {
    let count: u64;
    unsafe {
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) count, options(nomem, nostack, preserves_flags))
    };
    count
}
