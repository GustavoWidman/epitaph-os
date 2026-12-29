//! Round keys that nobody finds in memory once they are gone.

use core::hint::black_box;

/// Zeroes `values` even if nobody reads them again.
pub(crate) fn wipe_values<T: Copy + Default>(values: &mut [T]) {
    values.fill(T::default());
    // The compiler must take the zeroes for read, and so write them.
    black_box(values);
}

/// Copies a part of a key one byte at a time, so that none of it is in registers
/// for longer than that takes.
pub(crate) fn copy<const LEN: usize>(to: &mut [u8; LEN], from: &[u8; LEN]) {
    for (to, from) in to.iter_mut().zip(from) {
        *to = black_box(*from);
    }
}

/// What [`on_wiped_stack`] zeroes: over twice what making the keys of a disk
/// takes.
const STACK: usize = 2048;

/// Calls `f`, and zeroes the stack it ran on.
pub(crate) fn on_wiped_stack<R>(f: impl FnOnce() -> R) -> R {
    // Both are calls from the same frame, so theirs begin at the same place.
    #[inline(never)]
    fn call<R>(f: impl FnOnce() -> R) -> R {
        f()
    }
    #[inline(never)]
    fn wipe() {
        wipe_values(&mut [0u64; STACK / 8]);
    }
    let result = call(f);
    wipe();
    result
}
