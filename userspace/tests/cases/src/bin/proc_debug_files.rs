//! What `/proc` shows of a process to those who look after the system, but
//! not to every other user: its kernel stack and what its mounts did.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;

use cases::identity::{
    become_user, become_user_with, cap, expect, isolated, must, CAP_DAC_READ_SEARCH, CAP_SYS_ADMIN,
    CAP_SYS_PTRACE, GROUP, USER,
};
use cases::raw::{call, Sys, EACCES, EPERM};
use cases::supervise::{put_down, sleeper};
use cases::sys::Pid;

const PR_SET_DUMPABLE: u64 = 4;

fn errno<T>(result: std::io::Result<T>) -> Result<T, i32> {
    result.map_err(|err| err.raw_os_error().unwrap_or(0))
}

/// Opens and reads the stack of `pid`, which is root's, as a user with the
/// capabilities `kept` and the one that opens any file.
fn stack(pid: Pid, kept: u64, want: Result<(), i32>, who: &str) {
    isolated(|| {
        let kept = kept | cap(CAP_DAC_READ_SEARCH);
        become_user_with(USER, GROUP, &[], kept);
        let mut file = must(File::open(format!("/proc/{pid}/stack")), "open a stack");
        let read = errno(file.read_to_end(&mut Vec::new())).map(drop);
        expect(
            read,
            want,
            &format!("the stack of root's process for {who}"),
        );
    });
}

/// Who may administer the system does not see the stack of a process that
/// they may not trace, nor who may trace it that of the kernel.
fn stacks() {
    let child = sleeper();
    let (admin, tracer) = (cap(CAP_SYS_ADMIN), cap(CAP_SYS_PTRACE));
    stack(child, 0, Err(EACCES), "a user");
    stack(child, tracer, Err(EACCES), "who may trace it");
    stack(child, admin, Err(EPERM), "an administrator");
    stack(child, admin | tracer, Ok(()), "who may do both");
    put_down(child);
}

fn mounts() {
    let child = sleeper();
    let of = |pid: &str| format!("/proc/{pid}/mountstats");
    let path = of(&child.to_string());
    let mode = must(fs::metadata(&path), &path).mode();
    expect(mode & 0o7777, 0o400, "who may read mountstats");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1, 0, 0, 0]), "prctl");
        expect(errno(fs::read(&path)), Err(EACCES), "another user's");
        let own = errno(fs::read(of("self")));
        expect(own.is_ok_and(|text| !text.is_empty()), true, "one's own");
    });
    put_down(child);
}

fn main() {
    stacks();
    mounts();
}
