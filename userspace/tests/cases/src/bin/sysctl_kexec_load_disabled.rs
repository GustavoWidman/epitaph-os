//! `kernel.kexec_load_disabled`, which nobody takes back: no later test of
//! the same boot can load or unload a kernel. Tests run in the order of their
//! names, and those that do either come before this one.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use cases::fail;
use cases::raw::{call, Sys, EINVAL, EPERM};

const UNLOAD: u64 = 1;
const NO_INITRAMFS: u64 = 4;
const PATH: &str = "/proc/sys/kernel/kexec_load_disabled";

/// Writes `value`, which is an error and leaves `stays`.
fn refuses(value: &str, stays: &str) {
    let error = fs::write(PATH, value)
        .err()
        .and_then(|why| why.raw_os_error());
    if error != Some(EINVAL) {
        fail(format!("{PATH} takes {value} with {error:?}"));
    }
    let kept = fs::read_to_string(PATH).unwrap();
    if kept != stays {
        fail(format!("{PATH} is {kept:?} after {value}, not {stays:?}"));
    }
}

fn main() {
    let mode = fs::metadata(PATH).unwrap().permissions().mode() & 0o777;
    if mode != 0o644 {
        fail(format!("{PATH} has the mode {mode:o}"));
    }
    for value in ["0", "2", "-1", "x"] {
        refuses(value, "0\n");
    }
    fs::write(PATH, "1").unwrap();
    for value in ["0", "2"] {
        refuses(value, "1\n");
    }
    for (what, flags) in [
        ("a load", NO_INITRAMFS),
        ("an unload", UNLOAD),
        ("a flag of nobody's", 1 << 20),
    ] {
        let got = call(Sys::kexec_file_load, [u64::MAX, u64::MAX, 0, 0, flags]);
        if got != Err(EPERM) {
            fail(format!("{what} once disabled gave {got:?}"));
        }
    }
}
