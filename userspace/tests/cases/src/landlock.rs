//! Landlock's calls and constants, and the files its tests use.

use std::ffi::c_int;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::identity::{expect, must, PR_SET_NO_NEW_PRIVS};
use super::raw::{at, call, text, Sys, CWD};
use super::sys;

pub const EXECUTE: u64 = 1 << 0;
pub const WRITE_FILE: u64 = 1 << 1;
pub const READ_FILE: u64 = 1 << 2;
pub const READ_DIR: u64 = 1 << 3;
pub const REMOVE_DIR: u64 = 1 << 4;
pub const REMOVE_FILE: u64 = 1 << 5;
pub const MAKE_CHAR: u64 = 1 << 6;
pub const MAKE_DIR: u64 = 1 << 7;
pub const MAKE_REG: u64 = 1 << 8;
pub const MAKE_SOCK: u64 = 1 << 9;
pub const MAKE_FIFO: u64 = 1 << 10;
pub const MAKE_SYM: u64 = 1 << 12;
pub const REFER: u64 = 1 << 13;
pub const TRUNCATE: u64 = 1 << 14;
pub const IOCTL_DEV: u64 = 1 << 15;
pub const EVERY: u64 = (1 << 16) - 1;

pub const BIND_TCP: u64 = 1 << 0;
pub const CONNECT_TCP: u64 = 1 << 1;
pub const ABSTRACT_SOCKET: u64 = 1 << 0;
pub const SIGNAL: u64 = 1 << 1;

pub const PATH_BENEATH: u64 = 1;
pub const NET_PORT: u64 = 2;

pub const O_PATH: u64 = 0o10000000;
pub const RENAME_EXCHANGE: u64 = 2;
pub const HERE: &str = "/tmp/landlock";

pub fn errno<T>(result: io::Result<T>) -> Result<T, i32> {
    result.map_err(|err| err.raw_os_error().unwrap_or(0))
}

pub fn path(name: &str) -> String {
    format!("{HERE}/{name}")
}

/// Runs `test` in a process of its own, whose limits end with it.
pub fn limited(what: &str, test: impl FnOnce()) {
    let child = sys::spawn(|| {
        test();
        0
    });
    expect(sys::wait(child), 0, what);
}

pub fn create(attr: [u64; 3], size: u64, flags: u64) -> Result<OwnedFd, i32> {
    let args = [attr.as_ptr() as u64, size, flags];
    let fd = call(Sys::landlock_create_ruleset, args)?;
    // SAFETY: the call returned a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

pub fn add_beneath(ruleset: i32, fd: i32, rights: u64) -> Result<u64, i32> {
    let attr = [rights as u32, (rights >> 32) as u32, fd as u32];
    let args = [ruleset as u64, PATH_BENEATH, attr.as_ptr() as u64, 0];
    call(Sys::landlock_add_rule, args)
}

pub fn add_port(ruleset: i32, port: u64, rights: u64) -> Result<u64, i32> {
    let attr = [rights, port];
    let args = [ruleset as u64, NET_PORT, attr.as_ptr() as u64, 0];
    call(Sys::landlock_add_rule, args)
}

/// Opens `name` only to name it. The C library takes `O_PATH` for an access
/// mode, which the standard library chooses itself.
pub fn open_path(name: &str) -> OwnedFd {
    let fd = must(call(Sys::openat, [CWD, at(&text(name)), O_PATH]), name);
    // SAFETY: the call returned a new descriptor.
    unsafe { OwnedFd::from_raw_fd(fd as i32) }
}

/// A ruleset while a program writes it.
pub struct Rules(pub OwnedFd);

impl Rules {
    pub fn new(fs: u64, net: u64, scoped: u64) -> Rules {
        Rules(must(create([fs, net, scoped], 24, 0), "a ruleset"))
    }

    pub fn files(fs: u64) -> Rules {
        Rules::new(fs, 0, 0)
    }

    pub fn beneath(self, name: &str, rights: u64) -> Rules {
        let file = open_path(&path(name));
        let added = add_beneath(self.0.as_raw_fd(), file.as_raw_fd(), rights);
        expect(added, Ok(0), name);
        self
    }

    pub fn port(self, port: u16, rights: u64) -> Rules {
        let added = add_port(self.0.as_raw_fd(), port.into(), rights);
        expect(added, Ok(0), "a rule on a port");
        self
    }

    pub fn enforce(&self) {
        expect(
            call(Sys::prctl, [PR_SET_NO_NEW_PRIVS, 1]),
            Ok(0),
            "no new privileges",
        );
        expect(restrict(self.0.as_raw_fd(), 0), Ok(0), "the limits");
    }
}

pub fn restrict(ruleset: i32, flags: u64) -> Result<u64, i32> {
    call(Sys::landlock_restrict_self, [ruleset as u64, flags])
}

pub fn write(name: &str) -> Result<(), i32> {
    let file = errno(OpenOptions::new().write(true).open(path(name)))?;
    errno((&file).write_all(b"more")).map(|_| ())
}

pub fn read(name: &str) -> Result<usize, i32> {
    errno(fs::read(path(name))).map(|bytes| bytes.len())
}

pub fn list(name: &str) -> Result<(), i32> {
    errno(fs::read_dir(path(name))).map(|_| ())
}

pub fn rename(from: &str, to: &str) -> Result<(), i32> {
    errno(fs::rename(path(from), path(to)))
}

pub fn exchange(a: &str, b: &str) -> Result<u64, i32> {
    let (a, b) = (text(&path(a)), text(&path(b)));
    call(Sys::renameat2, [CWD, at(&a), CWD, at(&b), RENAME_EXCHANGE])
}

pub fn link(from: &str, to: &str) -> Result<(), i32> {
    errno(fs::hard_link(path(from), path(to)))
}

/// The files of a test, gone and made again.
pub fn tree(files: &[&str]) {
    let _ = fs::remove_dir_all(HERE);
    for file in files {
        let file = path(file);
        let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
        must(errno(fs::create_dir_all(dir)), dir);
        if file != format!("{dir}/") {
            must(errno(fs::write(&file, "some text")), &file);
        }
    }
}

pub fn sys_close(fd: u64) {
    // SAFETY: the caller made the descriptor and has no other use for it.
    unsafe { sys::close(fd as c_int) };
}
