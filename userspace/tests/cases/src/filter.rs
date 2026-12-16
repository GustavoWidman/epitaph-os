//! seccomp filters: what a program is made of, and the call that installs
//! one.

use crate::identity::{must, PR_SET_NO_NEW_PRIVS};
use crate::raw::{call, Sys};

pub const SET_MODE_STRICT: u64 = 0;
pub const SET_MODE_FILTER: u64 = 1;
pub const GET_ACTION_AVAIL: u64 = 2;
pub const TSYNC: u64 = 1;
pub const TSYNC_ESRCH: u64 = 16;

pub const KILL_PROCESS: u32 = 0x8000_0000;
pub const KILL_THREAD: u32 = 0;
pub const TRAP: u32 = 0x0003_0000;
pub const ERRNO: u32 = 0x0005_0000;
pub const TRACE: u32 = 0x7ff0_0000;
pub const USER_NOTIF: u32 = 0x7fc0_0000;
pub const LOG: u32 = 0x7ffc_0000;
pub const ALLOW: u32 = 0x7fff_0000;

pub const NUMBER: u32 = 0;
pub const ARCH: u32 = 4;
pub const ARGUMENT: u32 = 16;
pub const OWN_ARCH: u32 = if cfg!(target_arch = "x86_64") {
    0xc000_003e
} else {
    0xc000_00b7
};

/// `struct sock_filter`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Op {
    pub code: u16,
    pub yes: u8,
    pub no: u8,
    pub k: u32,
}

/// `struct sock_fprog`.
#[repr(C)]
pub struct Prog {
    len: u16,
    ops: *const Op,
}

impl Prog {
    /// The program is read until `ops` goes away.
    pub fn new(ops: &[Op]) -> Prog {
        Prog {
            len: ops.len() as u16,
            ops: ops.as_ptr(),
        }
    }
}

pub const fn load(offset: u32) -> Op {
    Op {
        code: 0x20,
        yes: 0,
        no: 0,
        k: offset,
    }
}

pub const fn skip_unless(value: u32, no: u8) -> Op {
    Op {
        code: 0x15,
        yes: 0,
        no,
        k: value,
    }
}

pub const fn ret(action: u32) -> Op {
    Op {
        code: 0x06,
        yes: 0,
        no: 0,
        k: action,
    }
}

pub fn seccomp(operation: u64, flags: u64, ops: &[Op]) -> Result<u64, i32> {
    let prog = Prog::new(ops);
    call(Sys::seccomp, [operation, flags, &raw const prog as u64])
}

pub fn add_filter(flags: u64, ops: &[Op]) -> Result<u64, i32> {
    seccomp(SET_MODE_FILTER, flags, ops)
}

/// `action` for one system call, and every other allowed.
pub fn only(sys: Sys, action: u32) -> [Op; 4] {
    [
        load(NUMBER),
        skip_unless(sys.number() as u32, 1),
        ret(action),
        ret(ALLOW),
    ]
}

pub fn no_new_privs() {
    must(call(Sys::prctl, [PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0]), "prctl");
}
