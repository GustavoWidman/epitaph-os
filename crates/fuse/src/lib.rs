//! The protocol between the kernel and a program that serves a filesystem
//! through `/dev/fuse`, version 7.45 and the older ones that servers still
//! ask for.
//!
//! Nothing here waits, takes a lock or touches the memory of a program. The
//! caller hands in the bytes that a server wrote, and gets back what they
//! say or the error they earn. A server is not trusted: whatever it writes,
//! nothing here panics or reads past the end.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod answer;
pub mod dirents;
pub mod init;
pub mod notify;
pub mod options;
pub mod proto;
pub mod queue;
pub mod request;

#[cfg(test)]
mod noise;

/// The longest name of a file that a server hears of or lists, if it takes
/// requests of more than one page.
pub const NAME_MAX: usize = 4095;
/// The longest name otherwise.
pub const NAME_LOW_MAX: usize = 1024;
/// The page that sizes in the protocol count in.
pub const PAGE_SIZE: usize = 4096;
/// What `statfs` reports as the type of the filesystem.
pub const MAGIC: i64 = 0x6573_5546;
