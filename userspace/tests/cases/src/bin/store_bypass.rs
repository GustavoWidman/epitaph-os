// standalone: Executes itself through /proc/self/exe.
//! `PR_SPEC_STORE_BYPASS`: a thread may have its loads run ahead of earlier
//! stores until it asks for the opposite. On aarch64 that is a bit of the
//! processor state, which a signal frame shows. What the call allows depends
//! on the CPU.

use std::fs;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::sys;

const PR_GET_SPECULATION_CTRL: u64 = 52;
const PR_SET_SPECULATION_CTRL: u64 = 53;
const STORE_BYPASS: u64 = 0;

const NOT_AFFECTED: u64 = 0;
const PRCTL: u64 = 1;
const ENABLE: u64 = 2;
const DISABLE: u64 = 4;
const FORCE_DISABLE: u64 = 8;
const DISABLE_NOEXEC: u64 = 16;

const EPERM: i32 = 1;
const ENXIO: i32 = 6;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;

fn get() -> Result<u64, i32> {
    call(Sys::prctl, [PR_GET_SPECULATION_CTRL, STORE_BYPASS, 0, 0, 0])
}

fn set(control: u64) -> Result<u64, i32> {
    let arguments = [PR_SET_SPECULATION_CTRL, STORE_BYPASS, control, 0, 0];
    call(Sys::prctl, arguments)
}

/// Whether the processor state of this thread allows it. x86_64 does not show
/// that.
#[cfg(target_arch = "aarch64")]
fn in_state() -> Option<bool> {
    use std::ffi::{c_int, c_void};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// `pstate` in the `ucontext` that a handler gets.
    const PSTATE: usize = 448;
    const SSBS: u64 = 1 << 12;
    static SEEN: AtomicU64 = AtomicU64::new(0);
    extern "C" fn look(_signal: c_int, _info: *mut c_void, context: *mut c_void) {
        // SAFETY: the kernel's `ucontext` has the field there.
        let pstate = unsafe { context.cast::<u8>().add(PSTATE).cast::<u64>().read() };
        SEEN.store(pstate, Ordering::Relaxed);
    }
    let handler = look as extern "C" fn(c_int, *mut c_void, *mut c_void) as usize;
    sys::set_handler(sys::SIGUSR1, handler, sys::SA_SIGINFO);
    must(
        call(
            Sys::tgkill,
            [
                u64::from(std::process::id()),
                must(call(Sys::gettid, [0; 0]), "gettid"),
                sys::SIGUSR1 as u64,
            ],
        ),
        "tgkill",
    );
    Some(SEEN.load(Ordering::Relaxed) & SSBS != 0)
}

#[cfg(target_arch = "x86_64")]
fn in_state() -> Option<bool> {
    None
}

/// Checks what the calling thread has.
fn has(control: u64, what: &str) {
    expect(get(), Ok(PRCTL | control), what);
    let allowed = in_state().unwrap_or(control == ENABLE);
    expect(allowed, control == ENABLE, &format!("the state of {what}"));
    let status = must(fs::read_to_string("/proc/thread-self/status"), "status");
    let shown = status
        .lines()
        .find_map(|line| line.strip_prefix("Speculation_Store_Bypass:\t"));
    let name = match control {
        ENABLE => "thread vulnerable",
        DISABLE => "thread mitigated",
        FORCE_DISABLE => "thread force mitigated",
        _ => "vulnerable",
    };
    expect(shown, Some(name), &format!("the status of {what}"));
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
    let odd = [PR_GET_SPECULATION_CTRL, STORE_BYPASS, 1, 0, 0];
    expect(call(Sys::prctl, odd), Err(EINVAL), "an argument too many");
    let odd = [PR_SET_SPECULATION_CTRL, STORE_BYPASS, ENABLE, 1, 0];
    expect(
        call(Sys::prctl, odd),
        Err(EINVAL),
        "an argument too many to set",
    );
    let unknown = [PR_GET_SPECULATION_CTRL, 77, 0, 0, 0];
    expect(call(Sys::prctl, unknown), Err(ENODEV), "another kind");

    match get() {
        Ok(NOT_AFFECTED) => return,
        // Nothing keeps the CPU from it, and the call says so.
        Ok(ENABLE) => return expect(set(DISABLE), Err(ENXIO), "what cannot be"),
        _ => has(ENABLE, "a program"),
    }
    expect(set(3), Err(ERANGE), "two controls at once");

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
        in_child(|| after_exec(DISABLE));
        expect(set(DISABLE_NOEXEC), Ok(0), "to disable it until exec");
        has(DISABLE_NOEXEC, "a thread that disabled it until exec");
        in_child(|| after_exec(ENABLE));
    });
    in_child(|| {
        expect(set(FORCE_DISABLE), Ok(0), "to disable it for good");
        expect(set(ENABLE), Err(EPERM), "to enable it after that");
        expect(set(DISABLE_NOEXEC), Err(EPERM), "until exec after that");
        expect(set(DISABLE), Ok(0), "to disable it again");
        has(FORCE_DISABLE, "a thread that disabled it for good");
        after_exec(FORCE_DISABLE);
    });
    has(ENABLE, "the first thread at the end");
}
