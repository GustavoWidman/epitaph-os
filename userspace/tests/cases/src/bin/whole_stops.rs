//! A parent hears of a stop once every thread of its child stands still, and
//! not while one is yet in a system call that does not stop, such as a
//! `vfork` whose child lives.

use std::ffi::c_int;
use std::fs;

use cases::identity::{expect, must};
use cases::ipc::expect_success;
use cases::raw::{call, Sys};
use cases::signals::{block, pending, take};
use cases::supervise::{clone3, end_with_parent, pause, until, CloneArgs};
use cases::sys;
use cases::sys::{Pid, SIGCHLD, WNOHANG};
use cases::trace::{kill, state_in, wait_status, Event, WCONTINUED};

const CLONE_VFORK: u64 = 0x4000;
const CLD_STOPPED: i32 = 5;
const CLD_CONTINUED: i32 = 6;
const WUNTRACED: c_int = 2;
const SIGCONT: c_int = 18;
const SIGSTOP: c_int = 19;

/// One thread sleeps, and the other waits for the child of its `vfork`, which
/// says so to `tell` and lives until there is something to read from `hold`.
/// The process does so as well after that.
fn two_threads(tell: c_int, hold: c_int) -> c_int {
    end_with_parent();
    std::thread::spawn(pause);
    let args = CloneArgs {
        flags: CLONE_VFORK,
        ..CloneArgs::fork()
    };
    let child = clone3(&args, || {
        end_with_parent();
        must(
            call(Sys::write, [tell as u64, c"x".as_ptr() as u64, 1]),
            "write",
        );
        read_one(hold);
        0
    });
    expect_success(must(child, "vfork"), "the child of the vfork");
    read_one(hold);
    0
}

fn read_one(fd: c_int) {
    let mut byte = 0u8;
    let read = call(Sys::read, [fd as u64, &raw mut byte as u64, 1]);
    expect(read, Ok(1), "read");
}

/// The thread of `process` that is not its first one.
fn other_thread(process: Pid) -> Pid {
    let tasks = must(fs::read_dir(format!("/proc/{process}/task")), "read_dir");
    let mut threads = tasks.filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok());
    let other = threads.find(|&thread| thread != process);
    other.expect("a second thread")
}

fn state_of(process: Pid, thread: Pid) -> char {
    state_in(&format!("/proc/{process}/task/{thread}/stat"))
}

/// Stops `process`, which has a thread that does not stop, and checks that
/// its parent hears nothing of that. The signal goes to `sleeper`, as the
/// other thread takes none while it waits.
fn stop_in_part(process: Pid, sleeper: Pid) {
    let stop = [process as u64, sleeper as u64, SIGSTOP as u64];
    must(call(Sys::tgkill, stop), "SIGSTOP");
    let stands = || state_of(process, sleeper) == 'T';
    until("the thread that sleeps stops", stands);
    let stopped = wait_status(process, WUNTRACED | WNOHANG);
    expect(stopped, Ok((0, 0)), "wait4 while a thread runs");
    expect(pending(SIGCHLD), false, "a SIGCHLD while a thread runs");
}

/// Takes a `SIGCHLD`, and what `wait4` with `options` says of `process`.
fn hear(process: Pid, options: c_int, want: (i32, i32, Event), what: &str) {
    let signal = take(SIGCHLD);
    // It begins with the status.
    let told = (signal.code, signal.value as i32);
    let (pid, status) = must(wait_status(process, options | WNOHANG), "wait4");
    expect(pid, process, what);
    expect((told.0, told.1, Event::decode(status)), want, what);
}

fn main() {
    block(&[SIGCHLD]);
    let ((ready, tell), (hold, let_go)) = (sys::pipe_pair(), sys::pipe_pair());
    let process = sys::spawn(|| two_threads(tell, hold));
    read_one(ready);
    let sleeper = other_thread(process);

    stop_in_part(process, sleeper);
    must(kill(process, SIGCONT), "SIGCONT");
    let cut_short = (CLD_STOPPED, 0, Event::Continued);
    hear(process, WCONTINUED, cut_short, "a stop that is cut short");
    until("the thread goes on", || state_of(process, sleeper) == 'S');

    stop_in_part(process, sleeper);
    let go_on = || must(sys::write_all(let_go, b"x"), "write");
    go_on();
    let whole = (CLD_STOPPED, SIGSTOP, Event::Signal(SIGSTOP));
    hear(process, WUNTRACED, whole, "a whole stop");
    must(kill(process, SIGCONT), "SIGCONT");
    let goes_on = (CLD_CONTINUED, SIGCONT, Event::Continued);
    hear(process, WCONTINUED, goes_on, "a SIGCONT");
    go_on();
    expect_success(process, "the process");
}
