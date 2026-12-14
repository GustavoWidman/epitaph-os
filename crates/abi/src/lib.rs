//! The Linux user ABI as personalities.

#![no_std]

#[allow(dead_code)]
mod generated;

pub use self::generated::{Errno, Sysno};
