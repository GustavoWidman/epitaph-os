//! The words of the device mapper: the lines of its tables, the data of its
//! ioctls and which target a sector belongs to.
//!
//! Nothing here touches a disk. What programs hand in is checked here, so all
//! of it takes whatever bytes come.

#![no_std]

extern crate alloc;

mod crypt;
mod flakey;
mod ioctl;
mod layout;
mod line;
mod log_writes;

pub use crypt::{Crypt, Key, Options, KEY_MAX};
pub use flakey::{Faults, Flakey, Writes};
pub use ioctl::{message, name_in, new_name, tables, Listed, Reply, Table, DATA};
pub use layout::{Extent, Layout};
pub use line::{Linear, Words};
pub use log_writes::{Entry, Flush, LogWrites, Order, Places, Super};

/// What a sector of a table's line counts.
pub const SECTOR: u64 = 512;

/// The kinds of targets and the versions of their interfaces, whose numbers
/// tell programs what each takes.
pub const TARGETS: [(&str, [u32; 3]); 6] = [
    ("crypt", [1, 28, 0]),
    ("error", [1, 7, 0]),
    ("flakey", [1, 5, 0]),
    ("linear", [1, 5, 0]),
    ("log-writes", [1, 1, 0]),
    ("zero", [1, 2, 0]),
];

/// The version of the ioctls.
pub const VERSION: [u32; 3] = [4, 50, 0];
