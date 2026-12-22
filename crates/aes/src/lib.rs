//! AES in the XTS mode (IEEE 1619), which disks are encrypted with.
//!
//! [`Xts`] runs on the CPU's AES instructions where there are any and
//! otherwise on a bitsliced implementation ([`soft`]), which looks nothing up
//! in memory and takes no branch by a key or by data, so the time either
//! takes says nothing of them.

#![no_std]

extern crate alloc;

mod secret;
pub mod soft;
mod xts;

pub use secret::{wipe, Secret};
pub use xts::{Engine, Run, Xts};

/// The bytes AES works on at once.
pub const BLOCK: usize = 16;
/// The most rounds, those of a 256-bit key.
const ROUNDS: usize = 14;
