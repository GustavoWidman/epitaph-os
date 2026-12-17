//! Linux console output in memory, independent of the tty and display hardware.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod font;
pub use font::{Font, LARGE, SMALL};
