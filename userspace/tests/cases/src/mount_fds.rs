//! Filesystems and mounts held by descriptors: `fsopen` and what follows it.

use crate::raw::{at, call, text, Sys, CWD};
use crate::sys;

const MOVE_MOUNT_F_EMPTY_PATH: u64 = 4;

const SET_FLAG: u64 = 0;
const SET_STRING: u64 = 1;
const SET_FD: u64 = 5;
pub const CREATE: u64 = 6;
pub const RECONFIGURE: u64 = 7;

pub fn fsopen(kind: &str) -> Result<u64, i32> {
    let kind = text(kind);
    call(Sys::fsopen, [at(&kind), 0])
}

/// Sets the option `key`, a flag without a value.
pub fn set(fd: u64, key: &str, value: Option<&str>) -> Result<u64, i32> {
    let key = text(key);
    match value {
        None => call(Sys::fsconfig, [fd, SET_FLAG, at(&key), 0, 0]),
        Some(value) => {
            let value = text(value);
            call(Sys::fsconfig, [fd, SET_STRING, at(&key), at(&value), 0])
        }
    }
}

/// Sets the option `key` to the file open as `file`.
pub fn set_file(fd: u64, key: &str, file: u64) -> Result<u64, i32> {
    let key = text(key);
    call(Sys::fsconfig, [fd, SET_FD, at(&key), 0, file])
}

pub fn command(fd: u64, command: u64) -> Result<u64, i32> {
    call(Sys::fsconfig, [fd, command, 0, 0, 0])
}

pub fn fsmount(fd: u64, attributes: u64) -> Result<u64, i32> {
    call(Sys::fsmount, [fd, 0, attributes])
}

/// Puts the mount `fd` holds on `path`.
pub fn attach(fd: u64, path: &str) -> Result<u64, i32> {
    let (empty, to) = (text(""), text(path));
    let args = [fd, at(&empty), CWD, at(&to), MOVE_MOUNT_F_EMPTY_PATH];
    call(Sys::move_mount, args)
}

pub fn close(fd: u64) {
    // SAFETY: the test opened it and is done with it.
    unsafe { sys::close(fd as i32) };
}
