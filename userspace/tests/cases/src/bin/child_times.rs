//! The `SIGCHLD` for a child that ends, stops or goes on, or for a traced
//! thread that ends, says how much CPU time that has used, in ticks of 10 ms.

use std::io::{pipe, Read, Write};
use std::time::Duration;

use cases::cputime::{clock, compute, CLOCK_PROCESS};
use cases::identity::must;
use cases::ipc::expect_success;
use cases::signals::{block, take, Taken};
use cases::{fail, sys, trace};

const CLD_EXITED: i32 = 1;
const CLD_STOPPED: i32 = 5;
const CLD_CONTINUED: i32 = 6;
const SIGCONT: i32 = 18;
const SIGSTOP: i32 = 19;

/// Takes the next `SIGCHLD`, which has `code`, and checks the time in it.
/// Linux counts it in ticks, some of which a busy host may take away.
fn check(code: i32, what: &str) {
    let taken = take(sys::SIGCHLD);
    assert_eq!(taken.code, code, "{what}: {taken:?}");
    // SAFETY: both have 128 bytes without padding.
    let words: [u64; 16] = unsafe { std::mem::transmute::<Taken, _>(taken) };
    // After the numbers, the ids and the status.
    let [user, system] = [words[4], words[5]];
    if !(5..=100).contains(&(user + system)) {
        fail(format!("{what}: {user} and {system} ticks of 200 ms"));
    }
}

fn child() {
    let child = sys::spawn(|| {
        compute(Duration::from_millis(200));
        trace::raise(SIGSTOP);
        // While the SIGCHLD that it goes on is pending, that of its end is lost.
        take(sys::SIGUSR1);
        assert!(clock(CLOCK_PROCESS) < Duration::from_secs(1));
        0
    });
    check(CLD_STOPPED, "a stop");
    // SAFETY: a plain call on a child of this process.
    unsafe { sys::kill(child, SIGCONT) };
    check(CLD_CONTINUED, "a SIGCONT");
    // SAFETY: as above.
    unsafe { sys::kill(child, sys::SIGUSR1) };
    check(CLD_EXITED, "the end");
    expect_success(child, "the child");
}

/// A thread of a child ends, which this process traces.
fn traced_thread() {
    let (mut tid_of, mut tells_tid) = must(pipe(), "pipe");
    let (mut told, mut tells) = must(pipe(), "pipe");
    let child = sys::spawn(|| {
        let thread = std::thread::spawn(move || {
            let tid = trace::own_tid().to_ne_bytes();
            must(tells_tid.write_all(&tid), "tell the tid");
            must(told.read_exact(&mut [0]), "wait for the tracer");
            compute(Duration::from_millis(200));
        });
        thread.join().is_err().into()
    });
    let mut tid = [0; 4];
    must(tid_of.read_exact(&mut tid), "the tid of the thread");
    let tid = sys::Pid::from_ne_bytes(tid);
    must(trace::ptrace(trace::SEIZE, tid, 0, 0), "PTRACE_SEIZE");
    must(tells.write_all(b"!"), "tell the thread");
    // The process itself ends once nobody has a claim on the thread.
    check(CLD_EXITED, "the end of a thread");
    must(trace::wait_status(tid, trace::WALL), "wait for the thread");
    take(sys::SIGCHLD);
    expect_success(child, "the child of the thread");
}

fn main() {
    block(&[sys::SIGCHLD, sys::SIGUSR1]);
    child();
    traced_thread();
}
