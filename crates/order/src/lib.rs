//! A store that every other CPU sees before this one looks elsewhere.

#![no_std]

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests;

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

/// Stores `value` before whatever this CPU loads next, of any ordering. When
/// two CPUs each store this way and then load what the other stored, at least
/// one of them finds it.
///
/// No other store promises that everywhere. A CPU may keep a `Release` store
/// to itself while it loads. A `SeqCst` store and a `SeqCst` load are in order
/// on every CPU, but QEMU, where it emulates aarch64 on x86_64, makes plain
/// instructions of the two, which that CPU may swap. A barrier it keeps, and
/// it costs aarch64 less than an exchange.
#[inline(always)]
pub fn store_first<A: Atomic>(atomic: &A, value: A::Value) {
    atomic.store_first(value);
}

/// What [`store_first`] stores to.
pub trait Atomic {
    type Value;

    fn store_first(&self, value: Self::Value);
}

macro_rules! atomics {
    ($($atomic:ty: $value:ty),*) => {$(
        impl Atomic for $atomic {
            type Value = $value;

            #[cfg(target_arch = "x86_64")]
            #[inline(always)]
            fn store_first(&self, value: $value) {
                // What a `SeqCst` store is there too.
                self.swap(value, Ordering::SeqCst);
            }

            #[cfg(not(target_arch = "x86_64"))]
            #[inline(always)]
            fn store_first(&self, value: $value) {
                self.store(value, Ordering::Release);
                core::sync::atomic::fence(Ordering::SeqCst);
            }
        }
    )*};
}

atomics!(AtomicBool: bool, AtomicU8: u8, AtomicU32: u32, AtomicU64: u64, AtomicUsize: usize);
