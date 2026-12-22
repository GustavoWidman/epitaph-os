// standalone: Executes itself through /proc/self/exe.
//! `PR_SPEC_INDIRECT_BRANCH`: a CPU may guess the branches of a thread from
//! those of other programs until the thread asks for the opposite. Whether it
//! can ask depends on the CPU, and an aarch64 kernel does not say.

use std::fs;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::sys;

const PR_GET_SPECULATION_CTRL: u64 = 52;
const PR_SET_SPECULATION_CTRL: u64 = 53;
const INDIRECT_BRANCH: u64 = 1;

const NOT_AFFECTED: u64 = 0;
const PRCTL: u64 = 1;
const ENABLE: u64 = 2;
const DISABLE: u64 = 4;
const FORCE_DISABLE: u64 = 8;
const DISABLE_NOEXEC: u64 = 16;

const EPERM: i32 = 1;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;

fn get() -> Result<u64, i32> {
    call(
        Sys::prctl,
        [PR_GET_SPECULATION_CTRL, INDIRECT_BRANCH, 0, 0, 0],
    )
}

fn set(control: u64) -> Result<u64, i32> {
    let arguments = [PR_SET_SPECULATION_CTRL, INDIRECT_BRANCH, control, 0, 0];
    call(Sys::prctl, arguments)
}

fn status_is(name: &str, what: &str) {
    let status = must(fs::read_to_string("/proc/thread-self/status"), "status");
    let shown = status
        .lines()
        .find_map(|line| line.strip_prefix("SpeculationIndirectBranch:\t"));
    expect(shown, Some(name), &format!("the status of {what}"));
}

/// Checks what the calling thread has.
fn has(control: u64, what: &str) {
    expect(get(), Ok(PRCTL | control), what);
    let name = match control {
        ENABLE => "conditional enabled",
        DISABLE => "conditional disabled",
        _ => "conditional force disabled",
    };
    status_is(name, what);
}

/// Runs `body` in a child, which passes if it returns.
fn in_child(body: impl FnOnce()) {
    let child = sys::spawn(|| {
        body();
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "a child");
}

/// Runs this program anew in a child, to find `control`.
fn after_exec(control: u64) {
    let error = Command::new("/proc/self/exe")
        .arg(control.to_string())
        .exec();
    panic!("exec: {error}");
}

fn main() {
    if let Some(control) = std::env::args().nth(1).and_then(|arg| arg.parse().ok()) {
        return has(control, "a new program");
    }
    if cfg!(target_arch = "aarch64") {
        expect(get(), Err(ENODEV), "what this kernel does not say");
        expect(set(DISABLE), Err(ENODEV), "nor change");
        return status_is("unknown", "a program");
    }
    let odd = [PR_GET_SPECULATION_CTRL, INDIRECT_BRANCH, 1, 0, 0];
    expect(call(Sys::prctl, odd), Err(EINVAL), "an argument too many");
    let odd = [PR_SET_SPECULATION_CTRL, INDIRECT_BRANCH, ENABLE, 1, 0];
    expect(
        call(Sys::prctl, odd),
        Err(EINVAL),
        "an argument too many to set",
    );
    for control in [0, ENABLE | DISABLE, DISABLE_NOEXEC] {
        expect(set(control), Err(ERANGE), "a control that there is not");
    }

    let known = must(get().map_err(std::io::Error::from_raw_os_error), "get");
    if matches!(known, NOT_AFFECTED | ENABLE) {
        // The CPU has no way to keep programs apart, or need not.
        expect(set(ENABLE), Ok(0), "what is so anyway");
        expect(set(DISABLE), Err(EPERM), "what cannot be");
        expect(set(FORCE_DISABLE), Err(EPERM), "nor for good");
        expect(get(), Ok(known), "the same as before");
        let name = match known {
            ENABLE => "always enabled",
            _ => "not affected",
        };
        return status_is(name, "a program");
    }
    has(ENABLE, "a program");
    in_child(|| {
        expect(set(DISABLE), Ok(0), "to disable it");
        has(DISABLE, "a thread that disabled it");
        in_child(|| has(DISABLE, "its child"));
        must(
            thread::spawn(|| {
                has(DISABLE, "its thread");
                expect(set(ENABLE), Ok(0), "to enable it");
                has(ENABLE, "a thread that enabled it");
            })
            .join()
            .map_err(|_| "panicked"),
            "a thread",
        );
        has(DISABLE, "a thread whose sibling enabled it");
        after_exec(DISABLE);
    });
    in_child(|| {
        expect(set(FORCE_DISABLE), Ok(0), "to disable it for good");
        expect(set(ENABLE), Err(EPERM), "to enable it after that");
        expect(set(DISABLE), Ok(0), "to disable it again");
        has(FORCE_DISABLE, "a thread that disabled it for good");
        after_exec(FORCE_DISABLE);
    });
    has(ENABLE, "the first thread at the end");
}
