//! Bytes that nobody finds in memory once they are gone.

use alloc::vec::Vec;
use core::{
    fmt,
    hint::black_box,
    ops::{Deref, DerefMut},
};

/// Overwrites what must not stay in memory.
pub fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    // The compiler must take the zeroes for read, and so write them.
    black_box(bytes);
}

/// Copies a key, which `to` has as many bytes as, one byte at a time. A copy of
/// whole words leaves the last ones in registers, and what is there may come to
/// memory: an interrupt saves it, or the compiler puts it into a field that has
/// no value.
///
/// # Panics
///
/// If `to` has room for more or for less.
pub fn copy_key(to: &mut [u8], from: &[u8]) {
    assert_eq!(to.len(), from.len(), "a key of another length");
    for (to, from) in to.iter_mut().zip(from) {
        *to = black_box(*from);
    }
}

/// As [`copy_key`] for one that may be long: all of it at once, and zeroes
/// behind it. The routine that copies them takes the same registers for both, of
/// which it has no more than there are zeroes.
///
/// # Panics
///
/// If `to` has room for more or for less.
pub fn copy_long_key(to: &mut [u8], from: &[u8]) {
    const ZEROES: [u8; 96] = [0; 96];
    to.copy_from_slice(from);
    let mut behind = ZEROES;
    // For a number that it knows the compiler would take other registers.
    let len = black_box(ZEROES.len());
    black_box(&mut behind)[..len].copy_from_slice(&black_box(&ZEROES)[..len]);
    black_box(&behind);
}

/// Bytes that are wiped before their memory goes back.
#[derive(Clone, Default, PartialEq, Eq)]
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

impl fmt::Debug for Secret {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{} bytes", self.0.len())
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // What a longer content left past the end goes too.
        self.0.resize(self.0.capacity(), 0);
        wipe(&mut self.0);
    }
}
