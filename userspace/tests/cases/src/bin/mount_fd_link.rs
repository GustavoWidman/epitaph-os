//! A proc descriptor link itself cannot serve as a mount point.

use std::ffi::CString;
use std::fs::File;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::namespaces::{mount, unshare, CLONE_NEWNS, MS_BIND};
use cases::raw::{call, Sys, ENOENT};

fn main() {
    const O_PATH: u64 = 0o10000000;
    const O_NOFOLLOW: u64 = if cfg!(target_arch = "aarch64") {
        0o100000
    } else {
        0o400000
    };
    must(unshare(CLONE_NEWNS), "private mounts");
    let file = must(File::open("/dev/null"), "open null");
    let path = must(
        CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())),
        "proc path",
    );
    let args = [
        (-100i64) as u64,
        path.as_ptr() as u64,
        O_PATH | O_NOFOLLOW,
        0,
    ];
    let link = must(call(Sys::openat, args), "open the link");
    let target = format!("/proc/self/fd/{link}");
    expect(
        mount("/dev/zero", &target, "", MS_BIND),
        Err(ENOENT),
        "bind onto link",
    );
}
