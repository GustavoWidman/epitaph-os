#![no_std]
//! The pure parts of the kernel's random number generator.
//!
//! A [`Pool`] hashes together whatever the machine offers that an attacker
//! cannot guess, and gives out seeds. A [`Key`] made of a seed expands to as
//! many bytes as anyone wants with ChaCha20, and replaces itself before the
//! bytes leave ("fast key erasure"): who later reads the kernel's memory
//! cannot work out what it gave before. A [`Generator`] is a key with the
//! bytes of its last expansion that no one has taken yet, from which short
//! requests are served.

mod blake2s;
pub mod chacha;
mod generator;
mod pool;
pub mod vmgenid;

pub use blake2s::Blake2s;
pub use generator::{Generator, Key, BATCH};
pub use pool::Pool;

/// Overwrites what must not stay in memory.
pub fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    // The compiler must take the zeroes for read, and so write them.
    core::hint::black_box(bytes);
}
