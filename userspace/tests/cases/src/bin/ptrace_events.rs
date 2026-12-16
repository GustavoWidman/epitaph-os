// standalone: Executes itself through /proc/self/exe.
//! The events a tracer asks to hear of: forks, clones, new programs and
//! ends, with the children that it gets to trace as well, and what becomes
//! of a tracee whose tracer lets go or dies.

use std::ffi::c_int;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::raw::{self, at, call, text, Sys};
use cases::supervise::{pause, put_down, until};
use cases::{fail, sys, trace::*};

fn wait_for(child: Pid) -> c_int {
    sys::exit_code(sys::wait(child)).unwrap_or(99)
}

/// Waits for the event, and returns the tid its message names.
fn child_event(pid: Pid, event: c_int) -> Pid {
    expect_next(pid, Event::Event(event), "an event of a new child");
    let info = must(siginfo(pid), "the siginfo of an event");
    expect(
        (info.signo, info.code),
        (SIGTRAP, SIGTRAP | event << 8),
        "an event",
    );
    message(pid) as Pid
}

fn forks() {
    let pid = traced(O_TRACEFORK | O_TRACEEXIT, || {
        wait_for(sys::spawn(|| 11)) + 1
    });
    go_on(pid, 0);
    let child = child_event(pid, EVENT_FORK);
    // The child is traced from the start, with the same options.
    expect_next(child, Event::Signal(SIGSTOP), "the first stop of a child");
    expect(tracer_of(child), own_tid(), "the tracer of a child");
    go_on(child, 0);
    expect_next(child, Event::Event(EVENT_EXIT), "the end of a child");
    expect(message(child), 11 << 8, "its status");
    go_on(child, 0);
    expect_next(child, Event::Exited(11), "the end of a child");
    go_on(pid, 0);
    expect_next(pid, Event::Signal(sys::SIGCHLD), "a SIGCHLD");
    go_on(pid, 0);
    expect_next(pid, Event::Event(EVENT_EXIT), "the end");
    expect(message(pid), 12 << 8, "the status");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(12), "the end");
}

/// A child of a tracee that was seized starts with a stop of its own kind.
fn forks_when_seized() {
    let (pid, go) = waiting(|| wait_for(sys::spawn(|| 5)));
    must(ptrace(SEIZE, pid, 0, O_TRACEFORK), "PTRACE_SEIZE");
    must(sys::write_all(go, &[1]).map_err(|_| 0), "write");
    let child = child_event(pid, EVENT_FORK);
    expect_next(child, Event::Event(EVENT_STOP), "the first stop of a child");
    go_on(child, 0);
    expect_next(child, Event::Exited(5), "the end of a child");
    go_on(pid, 0);
    expect_next(pid, Event::Signal(sys::SIGCHLD), "a SIGCHLD");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(5), "the end");
    cases::supervise::close(go);
}

/// `clone` with the flags of `vfork`, whose child runs on this stack.
fn vfork(child: extern "C" fn() -> !) -> Pid {
    extern "C" {
        fn clone(
            run: extern "C" fn(usize) -> c_int,
            stack: *mut u8,
            flags: c_int,
            argument: usize,
        ) -> Pid;
    }
    extern "C" fn run(child: usize) -> c_int {
        // SAFETY: `vfork` passes the function.
        let child: extern "C" fn() -> ! = unsafe { std::mem::transmute(child) };
        child()
    }
    static mut STACK: [u64; 2048] = [0; 2048];
    // SAFETY: the child ends before the parent goes on, and nobody else uses
    // the stack.
    unsafe {
        let top = (&raw mut STACK).cast::<u8>().add(16384);
        clone(run, top, 0x4100 | sys::SIGCHLD, child as usize)
    }
}

extern "C" fn leave() -> ! {
    // SAFETY: ends the child.
    unsafe { sys::_exit(6) }
}

fn vforks() {
    let pid = traced(O_TRACEVFORK | O_TRACEVFORKDONE, || wait_for(vfork(leave)));
    go_on(pid, 0);
    let child = child_event(pid, EVENT_VFORK);
    go_on(pid, 0);
    expect_next(child, Event::Signal(SIGSTOP), "the first stop of a child");
    expect(nothing_from(pid), true, "a parent that waits for its child");
    go_on(child, 0);
    expect(
        child_event(pid, EVENT_VFORK_DONE),
        child,
        "whom it waited for",
    );
    expect_next(child, Event::Exited(6), "the end of a child");
    go_on(pid, 0);
    expect_next(pid, Event::Signal(sys::SIGCHLD), "a SIGCHLD");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(6), "the end");
}

/// Threads are traced and end each on their own.
fn threads() {
    let pid = traced(O_TRACECLONE | O_TRACEEXIT, || {
        let thread = thread::spawn(own_tid);
        thread.join().map_or(1, |tid| c_int::from(tid == own_tid()))
    });
    go_on(pid, 0);
    let tid = child_event(pid, EVENT_CLONE);
    go_on(pid, 0);
    expect_next(tid, Event::Signal(SIGSTOP), "the first stop of a thread");
    go_on(tid, 0);
    expect_next(tid, Event::Event(EVENT_EXIT), "the end of a thread");
    go_on(tid, 0);
    expect_next(tid, Event::Exited(0), "the end of a thread");
    expect_next(pid, Event::Event(EVENT_EXIT), "the end");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(0), "the end");
}

/// The first thread of a process may end before others. Its end is told
/// last.
fn first_thread_ends_first() {
    static DONE: AtomicI32 = AtomicI32::new(0);
    let pid = traced(O_TRACECLONE, || {
        let first = own_tid();
        thread::spawn(move || {
            let gone = || state_of(first) == 'Z';
            while !gone() {
                thread::sleep(Duration::from_millis(1));
            }
            DONE.store(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(20));
            // SAFETY: ends the process.
            unsafe { sys::_exit(13) }
        });
        let _ = call(Sys::exit, [7]);
        0
    });
    go_on(pid, 0);
    let tid = child_event(pid, EVENT_CLONE);
    expect_next(tid, Event::Signal(SIGSTOP), "the first stop of a thread");
    go_on(tid, 0);
    go_on(pid, 0);
    until("the first thread ends", || state_of(pid) == 'Z');
    expect(
        nothing_from(pid),
        true,
        "a first thread that ended before another",
    );
    expect_next(tid, Event::Exited(13), "the end of the last thread");
    expect_next(pid, Event::Exited(13), "the end of the process");
}

fn run_again(argument: &str) -> c_int {
    let (program, argument) = (text("/proc/self/exe"), text(argument));
    let argv = [at(&program), at(&argument), 0];
    let environment = [0u64];
    let _ = call(
        Sys::execve,
        [
            at(&program),
            argv.as_ptr() as u64,
            environment.as_ptr() as u64,
        ],
    );
    98
}

/// A new program is a `SIGTRAP` for a tracer that did not ask, and an event
/// for one that did.
fn programs() {
    let pid = traced(0, || run_again("exit-14"));
    go_on(pid, 0);
    expect_next(pid, Event::Signal(SIGTRAP), "a new program");
    expect(must(siginfo(pid), "siginfo").code, sys::SI_USER, "its code");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(14), "the end");

    let pid = traced(O_TRACEEXEC, || run_again("exit-14"));
    go_on(pid, 0);
    expect_next(pid, Event::Event(EVENT_EXEC), "a new program");
    expect(message(pid) as Pid, pid, "who it was before");
    go_on(pid, 0);
    expect_next(pid, Event::Exited(14), "the end");

    // Nothing for one that seized and did not ask.
    let (pid, go) = waiting(|| run_again("exit-14"));
    must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE");
    must(sys::write_all(go, &[1]).map_err(|_| 0), "write");
    expect_next(pid, Event::Exited(14), "the end");
    cases::supervise::close(go);
}

/// `execve` by a thread that is not the first gives it the id of the
/// process. The tracer hears who it was, and nothing more of the first.
fn programs_of_other_threads() {
    let pid = traced(O_TRACECLONE | O_TRACEEXEC, || {
        thread::spawn(|| run_again("exit-14"));
        pause()
    });
    go_on(pid, 0);
    let tid = child_event(pid, EVENT_CLONE);
    expect_next(tid, Event::Signal(SIGSTOP), "the first stop of a thread");
    go_on(pid, 0);
    go_on(tid, 0);
    expect_next(pid, Event::Event(EVENT_EXEC), "a new program");
    expect(message(pid) as Pid, tid, "who it was before");
    expect(ptrace(CONT, tid, 0, 0), Err(raw::ESRCH), "the id it had");
    expect(
        wait_status(tid, WALL),
        Err(sys::ECHILD),
        "waiting for the id it had",
    );
    go_on(pid, 0);
    expect_next(pid, Event::Exited(14), "the end");
}

/// A tracer that lets go leaves the process running.
fn detaches() {
    let pid = traced(O_TRACEEXIT | O_TRACESYSGOOD, || 15);
    must(ptrace(DETACH, pid, 0, 0), "PTRACE_DETACH");
    expect(ptrace(CONT, pid, 0, 0), Err(raw::ESRCH), "a tracee let go");
    expect(sys::exit_code(sys::wait(pid)), Some(15), "the end");
}

/// What is left of a tracee when its tracer dies: it goes on, or is killed
/// when the tracer wanted that.
fn tracers_die() {
    for (options, survives) in [(0, true), (O_EXITKILL, false)] {
        let pid = cases::supervise::sleeper();
        let tracer = sys::spawn(|| {
            must(ptrace(SEIZE, pid, 0, options), "PTRACE_SEIZE");
            must(ptrace(INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
            expect_next(pid, Event::Event(EVENT_STOP), "an interrupt");
            if state_of(pid) != 't' {
                fail("a tracee that does not stand");
            }
            0
        });
        expect(sys::exit_code(sys::wait(tracer)), Some(0), "the tracer");
        if survives {
            until("the tracee goes on", || state_of(pid) == 'S');
            expect(tracer_of(pid), 0, "the tracer left");
            put_down(pid);
        } else {
            expect(
                sys::term_signal(sys::wait(pid)),
                Some(sys::SIGKILL),
                "its end",
            );
        }
    }
}

/// A thread that traces ends without the rest of its process.
fn tracing_threads_die() {
    let pid = cases::supervise::sleeper();
    let traced = thread::spawn(move || {
        must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE");
        tracer_of(pid) == own_tid()
    });
    expect(traced.join().ok(), Some(true), "the tracer");
    until("the tracee has no tracer", || tracer_of(pid) == 0);
    must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE by another");
    put_down(pid);
}

/// The message of a fatal signal is its wait status.
fn killed() {
    let pid = traced(O_TRACEEXIT, || {
        raise(sys::SIGTERM);
        0
    });
    go_on(pid, 0);
    expect_next(pid, Event::Signal(sys::SIGTERM), "the delivery");
    go_on(pid, sys::SIGTERM);
    expect_next(pid, Event::Event(EVENT_EXIT), "the end");
    expect(message(pid), sys::SIGTERM as u64, "the status");
    go_on(pid, 0);
    expect_next(pid, Event::Killed(sys::SIGTERM, false), "the end");
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("exit-14") {
        std::process::exit(14);
    }
    forks();
    forks_when_seized();
    vforks();
    threads();
    first_thread_ends_first();
    programs();
    programs_of_other_threads();
    detaches();
    tracers_die();
    tracing_threads_die();
    killed();
}
