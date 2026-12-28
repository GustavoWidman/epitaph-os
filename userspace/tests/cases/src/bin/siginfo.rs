//! A handler installed with `SA_SIGINFO` receives the sender in `siginfo_t`:
//! `SI_USER` and our pid for a `kill` to ourselves, `CLD_EXITED`, the child's
//! pid and its exit code for the `SIGCHLD` of a child that exits.

use std::ffi::{c_int, c_void};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use cases::fail;
use cases::sys::{self, SigInfo};

static SIGNO: AtomicI32 = AtomicI32::new(0);
static CODE: AtomicI32 = AtomicI32::new(-1);
static PID: AtomicI32 = AtomicI32::new(0);
static STATUS: AtomicI32 = AtomicI32::new(-1);

extern "C" fn handler(signal: c_int, info: *mut SigInfo, _context: *mut c_void) {
    // SAFETY: the kernel passes a valid siginfo_t to an SA_SIGINFO handler.
    let info = unsafe { &*info };
    CODE.store(info.code, Ordering::SeqCst);
    PID.store(info.pid, Ordering::SeqCst);
    STATUS.store(info.status, Ordering::SeqCst);
    // Last, so that a reader that sees it sees the rest.
    SIGNO.store(
        if info.signo == signal {
            signal
        } else {
            -info.signo
        },
        Ordering::SeqCst,
    );
}

fn install(signal: c_int) {
    SIGNO.store(0, Ordering::SeqCst);
    sys::set_handler(
        signal,
        handler as extern "C" fn(c_int, *mut SigInfo, *mut c_void) as usize,
        sys::SA_SIGINFO,
    );
}

fn main() {
    // SAFETY: plain libc call.
    let me = unsafe { sys::getpid() };

    install(sys::SIGUSR1);
    // SAFETY: plain libc call; the handler is installed.
    unsafe { sys::kill(me, sys::SIGUSR1) };
    // A signal a thread sends itself is delivered before kill returns.
    check("kill to self", sys::SIGUSR1, sys::SI_USER, me, None);

    let flags = sys::SA_SIGINFO | i32::MIN;
    sys::set_handler(sys::SIGUSR1, handler as *const () as usize, flags);
    let action = || {
        let mut words = [0u64; 4];
        let args = [sys::SIGUSR1 as u64, 0, words.as_mut_ptr() as u64, 8];
        cases::identity::must(
            cases::raw::call(cases::raw::Sys::rt_sigaction, args),
            "sigaction",
        );
        words
    };
    let mut expected = action();
    assert_eq!(expected[1] as i32 & flags, flags);
    flags_that_are_known();
    expected[0] = 0;
    cases::trace::raise(sys::SIGUSR1);
    assert_eq!(action(), expected);

    install(sys::SIGCHLD);
    let child = sys::spawn(|| 7);
    let deadline = Instant::now() + Duration::from_secs(5);
    while SIGNO.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    check("SIGCHLD", sys::SIGCHLD, sys::CLD_EXITED, child, Some(7));
    sys::wait(child);
}

/// A program finds out which flags there are by which of them stay.
fn flags_that_are_known() {
    const SA_UNSUPPORTED: u64 = 0x400;
    const SA_EXPOSE_TAGBITS: u64 = 0x800;
    const SIGUSR2: u64 = 12;
    let mut words = [0, SA_UNSUPPORTED | SA_EXPOSE_TAGBITS | 1 << 40, 0, 0];
    let place = words.as_mut_ptr() as u64;
    for args in [[SIGUSR2, place, 0, 8], [SIGUSR2, 0, place, 8]] {
        let result = cases::raw::call(cases::raw::Sys::rt_sigaction, args);
        cases::identity::must(result, "rt_sigaction");
    }
    assert_eq!(words[1], SA_EXPOSE_TAGBITS, "the flags that are kept");
}

fn check(what: &str, signal: c_int, code: c_int, pid: c_int, status: Option<c_int>) {
    let got = SIGNO.load(Ordering::SeqCst);
    if got == 0 {
        fail(format!("{what}: the handler did not run"));
    }
    if got != signal {
        fail(format!("{what}: si_signo is {}, expected {signal}", -got));
    }
    let got = CODE.load(Ordering::SeqCst);
    if got != code {
        fail(format!("{what}: si_code is {got}, expected {code}"));
    }
    let got = PID.load(Ordering::SeqCst);
    if got != pid {
        fail(format!("{what}: si_pid is {got}, expected {pid}"));
    }
    if let Some(status) = status {
        let got = STATUS.load(Ordering::SeqCst);
        if got != status {
            fail(format!("{what}: si_status is {got}, expected {status}"));
        }
    }
}
