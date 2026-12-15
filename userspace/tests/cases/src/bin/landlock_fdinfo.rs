//! Landlock: the descriptors of a process outside are listed by `fdinfo` only
//! to who may trace it.

use std::fs;

use cases::identity::{become_user, expect, must};
use cases::landlock::{errno, limited, Rules, BIND_TCP};
use cases::raw::{call, Sys, EACCES};
use cases::sys;

const PR_SET_DUMPABLE: u64 = 4;

fn main() {
    limited("a user's process", || {
        become_user(1000, 1000, &[]);
        // Nobody else may trace a process that changed its user.
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "prctl");
        // SAFETY: plain libc call.
        let outside = unsafe { sys::getpid() };
        let list = move || errno(fs::read_dir(format!("/proc/{outside}/fdinfo"))).map(|_| ());
        limited("a free child", || expect(list(), Ok(()), "fdinfo"));
        limited("a confined child", || {
            Rules::new(0, BIND_TCP, 0).enforce();
            expect(list(), Err(EACCES), "fdinfo of a process outside");
        });
    });
}
