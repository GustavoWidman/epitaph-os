//! The lock under every spinlock: who waits for it looks again and again.
//!
//! A CPU that lets go of a lock has its cache line, so it takes the lock again
//! before another one gets there, as often as it wants to. x86_64 moves the
//! line around often enough. On aarch64 a waiter may also find the lock free
//! and lose its store to the other CPU each time, so [`Raw`] has a mark there
//! which holds newcomers off.

#![no_std]

#[cfg(test)]
extern crate std;

#[cfg(any(target_arch = "aarch64", test))]
mod marked;
mod mutex;
#[cfg(any(not(target_arch = "aarch64"), test))]
mod plain;
#[cfg(test)]
mod tests;

pub use mutex::{set_relax, Mutex, MutexGuard};

#[cfg(target_arch = "aarch64")]
pub use marked::Raw;
#[cfg(not(target_arch = "aarch64"))]
pub use plain::Raw;
