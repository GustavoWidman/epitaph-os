#![no_std]
//! The pure parts of the kernel's random number generator.

mod blake2s;
pub mod chacha;

pub use blake2s::Blake2s;

/// Overwrites what must not stay in memory.
pub fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    // The compiler must take the zeroes for read, and so write them.
    core::hint::black_box(bytes);
}
