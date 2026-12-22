// standalone: Executes a copy of itself.
//! The signal that a parent gets for the end of a child, which `clone`
//! chooses: a parent that runs another program since then hears `SIGCHLD`.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU32, Ordering};

use cases::identity::{become_user, expect, install, must};
use cases::raw::{at, call, text, Sys};
use cases::supervise::{close, end_with_parent, until};
use cases::trace::{wait_status, WALL};
use cases::{fail, sys};

const PROGRAM: &str = "/tmp/exit-signals-program";
const SIGCHLD: u64 = sys::SIGCHLD as u64;
const SIGKILL: u64 = sys::SIGKILL as u64;
const SIGUSR1: u64 = sys::SIGUSR1 as u64;

static CAUGHT: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

extern "C" fn count(signal: c_int) {
    CAUGHT[usize::from(signal == sys::SIGCHLD)].fetch_add(1, Ordering::Relaxed);
}

/// How often `SIGUSR1` and `SIGCHLD` came.
fn caught() -> [u32; 2] {
    [0, 1].map(|which| CAUGHT[which].load(Ordering::Relaxed))
}

fn catch() {
    for signal in [sys::SIGUSR1, sys::SIGCHLD] {
        sys::set_handler(signal, count as *const () as usize, sys::SA_RESTART);
    }
}

/// A child whose end the parent hears of with `signal`, 0 for none.
fn child(signal: u64, body: impl FnOnce() -> c_int) -> sys::Pid {
    match must(call(Sys::clone, [signal]), "clone") as sys::Pid {
        // SAFETY: ends the child without the parent's atexit handlers.
        0 => unsafe { sys::_exit(body()) },
        pid => pid,
    }
}

fn execute(arguments: &[&str]) -> ! {
    let words: Vec<_> = [&[PROGRAM], arguments]
        .concat()
        .into_iter()
        .map(text)
        .collect();
    let mut argv: Vec<u64> = words.iter().map(at).collect();
    argv.push(0);
    let result = call(Sys::execve, [argv[0], argv.as_ptr() as u64, 0]);
    fail(format!("execve: {result:?}"));
}

/// The program that a parent runs: lets its child `pid` end, which reads from
/// the pipe that `fd` writes to, and says what it heard.
fn heir(pid: &str, fd: &str) {
    catch();
    close(fd.parse().unwrap());
    let pid = pid.parse().unwrap();
    // The signal it chose is what a wait goes by all the same.
    expect(must(wait_status(pid, WALL), "wait4"), (pid, 0), "the child");
    until("a SIGCHLD", || caught()[1] > 0);
    expect(caught(), [0, 1], "what the program heard");
}

/// Has a process of an ordinary user make a child that ends with `signal`,
/// and then run a program with permissions `mode`.
fn inherited(signal: u64, mode: u32) {
    install(PROGRAM, 0, 0, mode);
    let parent = sys::spawn(|| {
        become_user(1000, 1000, &[]);
        let (read, write) = sys::pipe_pair();
        let child = child(signal, || {
            close(write);
            let _ = sys::read_to_end(read);
            0
        });
        close(read);
        execute(&["heir", &child.to_string(), &write.to_string()])
    });
    let what = format!("a {mode:o} program whose child ends with signal {signal}");
    expect(sys::wait(parent), 0, &what);
}

/// The signal arrives where the parent goes on with the same program.
fn chosen() {
    catch();
    for (signal, want) in [(SIGUSR1, [1, 0]), (SIGCHLD, [1, 1]), (0, [1, 1])] {
        let child = child(signal, || 0);
        expect(
            must(wait_status(child, WALL), "wait4"),
            (child, 0),
            "a child",
        );
        expect(caught(), want, &format!("after signal {signal}"));
    }
}

/// The program that a child runs: the process that made it hears of its end
/// as of that of any other child.
fn heard_as_a_child() {
    let before = caught()[1];
    let child = child(0, || execute(&["nothing"]));
    until("a SIGCHLD of a program", || caught()[1] > before);
    expect(wait_status(child, 0), Ok((child, 0)), "wait4 for a program");
}

fn main() {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        ["heir", pid, fd] => return heir(pid, fd),
        ["nothing"] => return,
        _ => end_with_parent(),
    }
    chosen();
    for mode in [0o755, 0o4755] {
        for signal in [SIGCHLD, SIGUSR1, SIGKILL, 0] {
            inherited(signal, mode);
        }
    }
    install(PROGRAM, 0, 0, 0o755);
    heard_as_a_child();
    let _ = std::fs::remove_file(PROGRAM);
}
