//! When a machine with full swap is out of memory rather than slow, without
//! a kernel: which pages of files are read again soon after they were
//! dropped, and for how long too few are left of them.

#![no_std]

mod dropped;
mod need;
#[cfg(test)]
mod tests;

pub use dropped::Dropped;
pub use need::{Look, Memory, Need};
