//! The locks of `fcntl` and `flock` on files, with the error that each call
//! ends with, or 0.

use std::fs::File;
use std::os::fd::AsRawFd;

use crate::namespaces::must;
use crate::raw::{call, Sys};

pub const F_GETLK: u64 = 5;
pub const F_SETLK: u64 = 6;
pub const F_SETLKW: u64 = 7;
pub const F_OFD_GETLK: u64 = 36;
pub const F_OFD_SETLK: u64 = 37;
pub const F_OFD_SETLKW: u64 = 38;

pub const F_RDLCK: i16 = 0;
pub const F_WRLCK: i16 = 1;
pub const F_UNLCK: i16 = 2;

pub const LOCK_SH: u64 = 1;
pub const LOCK_EX: u64 = 2;
pub const LOCK_NB: u64 = 4;
pub const LOCK_UN: u64 = 8;

/// `struct flock`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flock {
    pub kind: i16,
    pub whence: i16,
    pub start: i64,
    pub len: i64,
    pub pid: i32,
}

/// `kind` for `len` bytes from `start` on, or for all from there on if `len` is
/// 0.
fn lock_of(kind: i16, (start, len): (i64, i64)) -> Flock {
    Flock {
        kind,
        whence: 0,
        start,
        len,
        pid: 0,
    }
}

pub fn record(file: &File, command: u64, kind: i16, range: (i64, i64)) -> i32 {
    let lock = lock_of(kind, range);
    let args = [file.as_raw_fd() as u64, command, &raw const lock as u64];
    call(Sys::fcntl, args).err().unwrap_or(0)
}

/// What `command` says is in the way of an exclusive lock of `range`.
pub fn in_the_way(file: &File, command: u64, range: (i64, i64)) -> Flock {
    let mut lock = lock_of(F_WRLCK, range);
    let args = [file.as_raw_fd() as u64, command, &raw mut lock as u64];
    must(call(Sys::fcntl, args), "F_GETLK");
    lock
}

pub fn flock(file: &File, operation: u64) -> i32 {
    let args = [file.as_raw_fd() as u64, operation];
    call(Sys::flock, args).err().unwrap_or(0)
}
