//! Bytes that nobody finds in memory once they are gone.

use alloc::vec::Vec;
use core::{
    hint::black_box,
    ops::{Deref, DerefMut},
};

/// Zeroes `values` even if nobody reads them again.
pub(crate) fn wipe_values<T: Copy + Default>(values: &mut [T]) {
    values.fill(T::default());
    // The compiler must take the zeroes for read, and so write them.
    black_box(values);
}

/// Zeroes `bytes` even if nobody reads them again.
pub fn wipe(bytes: &mut [u8]) {
    wipe_values(bytes);
}

/// Bytes that are zeroed before their memory goes back.
pub struct Secret(Vec<u8>);

impl Secret {
    /// Takes `bytes` over where they are, without a copy.
    pub fn new(bytes: Vec<u8>) -> Secret {
        Secret(bytes)
    }
}

impl Deref for Secret {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for Secret {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // What a longer content left past the end goes too.
        self.0.resize(self.0.capacity(), 0);
        wipe(&mut self.0);
    }
}
