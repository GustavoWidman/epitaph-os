//! Round keys that nobody finds in memory once they are gone.

use core::hint::black_box;

/// Zeroes `values` even if nobody reads them again.
pub(crate) fn wipe_values<T: Copy + Default>(values: &mut [T]) {
    values.fill(T::default());
    // The compiler must take the zeroes for read, and so write them.
    black_box(values);
}
