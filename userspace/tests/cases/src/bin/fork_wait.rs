//! `fork` and `waitpid`: the status of a child that exits, of one killed by a
//! signal, `WNOHANG` on a running child and `ECHILD` with none left. `kill`
//! finds a child that has exited, and its process group, until it is reaped.

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, ESRCH};
use cases::sys::{self, Pid};

fn main() {
    exits_with_code();
    killed_by_own_signal();
    wnohang_then_killed();
    killed_after_exit();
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

fn killed_after_exit() {
    const P_PID: u64 = 1;
    const WEXITED_WNOWAIT: u64 = 0x0100_0004;
    let pid = sys::spawn(|| {
        must(call(Sys::setpgid, [0; 2]), "setpgid");
        7
    });
    must(
        call(Sys::waitid, [P_PID, pid as u64, 0, WEXITED_WNOWAIT, 0]),
        "waitid(WEXITED | WNOWAIT)",
    );
    // SAFETY: plain libc call.
    let kill = |target: Pid, signal: i32| match unsafe { sys::kill(target, signal) } {
        0 => Ok(0),
        _ => Err(sys::errno()),
    };
    for (target, what) in [(pid, "an exited child"), (-pid, "its process group")] {
        for signal in [0, sys::SIGTERM, sys::SIGKILL] {
            must(
                kill(target, signal),
                &format!("kill of {what} with signal {signal}"),
            );
        }
    }
    let status = sys::wait(pid);
    if sys::exit_code(status) != Some(7) {
        fail(format!(
            "a child killed after it exited 7 has wait status {status:#x}"
        ));
    }
    for target in [pid, -pid] {
        expect(kill(target, 0), Err(ESRCH), "kill of a reaped child");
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
