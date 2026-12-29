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
//!
//! What must not stay in memory once it is gone is a [`Secret`].

extern crate alloc;

mod blake2s;
pub mod chacha;
mod generator;
mod pool;
mod secret;
pub mod vmgenid;

pub use blake2s::Blake2s;
pub use generator::{Generator, Key, BATCH};
pub use pool::Pool;
pub use secret::{copy_key, copy_long_key, wipe, Secret};
