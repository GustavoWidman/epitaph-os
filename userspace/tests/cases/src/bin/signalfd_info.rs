//! fdinfo shows the effective signal set, including changes to the mask.

use std::fs;

use cases::identity::must;
use cases::raw::{call, Sys};
use cases::sys::{SIGUSR1, SIGUSR2};

const SIGKILL: i32 = 9;
const SIGSTOP: i32 = 19;

fn main() {
    let mut fd = u64::MAX;
    for signal in [SIGUSR1, SIGUSR2] {
        let wanted = 1u64 << (signal - 1);
        let set = wanted | (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1));
        fd = must(
            call(Sys::signalfd4, [fd, &raw const set as u64, 8, 0]),
            "signalfd",
        );
        let info = must(
            fs::read_to_string(format!("/proc/self/fdinfo/{fd}")),
            "fdinfo",
        );
        assert!(
            info.contains(&format!("sigmask:\t{wanted:016x}\n")),
            "{info}"
        );
    }
}
