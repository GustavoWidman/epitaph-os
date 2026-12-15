//! The parts of a core dump that need no kernel: where `core_pattern` has it
//! go, what `coredump_filter` puts into it, and the ELF file itself.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod elf;
mod filter;
mod pattern;

pub use self::elf::{Core, File, Mapping, Thread, MAX_FILES};
pub use self::filter::{Filter, Memory};
pub use self::pattern::{Facts, Pattern, Target};
