//! `fork` and `waitpid`: the status of a child that exits, of one killed by a
//! signal, `WNOHANG` on a running child and `ECHILD` with none left.

use cases::fail;
use cases::sys::{self, Pid};

fn main() {
    exits_with_code();
    killed_by_own_signal();
    wnohang_then_killed();
    no_children_left();
}

fn exits_with_code() {
    let pid = sys::spawn(|| 42);
    let status = sys::wait(pid);
    if sys::exit_code(status) != Some(42) {
        fail(format!("child that exits 42 has wait status {status:#x}"));
    }
}

fn killed_by_own_signal() {
    let pid = sys::spawn(|| {
        // SAFETY: plain libc calls; SIGUSR1 is unhandled, so it kills.
        unsafe { sys::kill(sys::getpid(), sys::SIGUSR1) };
        0
    });
    let status = sys::wait(pid);
    if sys::term_signal(status) != Some(sys::SIGUSR1) {
        fail(format!(
            "child that sends itself SIGUSR1 has wait status {status:#x}, expected killed by {}",
            sys::SIGUSR1
        ));
    }
}

fn wnohang_then_killed() {
    let pid = sys::spawn(|| loop {
        // SAFETY: plain libc call.
        unsafe { sys::pause() };
    });
    let mut status = 0;
    // SAFETY: `status` is a valid out pointer.
    let got: Pid = unsafe { sys::waitpid(pid, &mut status, sys::WNOHANG) };
    if got != 0 {
        fail(format!(
            "waitpid(WNOHANG) on a running child returned {got}, expected 0"
        ));
    }
    // SAFETY: plain libc call.
    if unsafe { sys::kill(pid, sys::SIGTERM) } != 0 {
        fail(format!(
            "kill(child, SIGTERM) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let status = sys::wait(pid);
    if sys::term_signal(status) != Some(sys::SIGTERM) {
        fail(format!(
            "child killed with SIGTERM has wait status {status:#x}"
        ));
    }
}

fn no_children_left() {
    let mut status = 0;
    // SAFETY: `status` is a valid out pointer.
    let got = unsafe { sys::waitpid(-1, &mut status, 0) };
    let errno = sys::errno();
    if got != -1 || errno != sys::ECHILD {
        fail(format!(
            "waitpid(-1) with no children returned {got} errno {errno}, expected ECHILD"
        ));
    }
}
