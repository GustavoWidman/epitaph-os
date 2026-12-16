// standalone: Executes itself through /proc/self/exe.
//! Tracers, tracees and signals that get in each other's way: a tracee
//! killed wherever it stands, threads that end while a tracer attaches to
//! them, two tracers after one process, stops and `SIGCONT` while a tracer
//! comes and goes, and tracers that die.

use std::ffi::c_int;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::raw::{self, call, Sys};
use cases::supervise::{count, end_with_parent, pause, put_down, shared, sleeper};
use cases::supervise::{until, until_counted};
use cases::{fail, sys, trace::*};

/// How long each race runs.
const TIME: Duration = Duration::from_millis(60);

fn for_a_while(mut round: impl FnMut()) {
    let end = Instant::now() + TIME;
    while Instant::now() < end {
        round();
    }
}

/// A kind of stop, and what makes a tracee that stands there.
type Stand = (&'static str, fn() -> Pid);

/// `SIGKILL` ends a tracee in every kind of stop, and all its threads.
fn killed_where_they_stand() {
    let stands: [Stand; 5] = [
        ("a signal", || traced(0, pause)),
        ("a call", || {
            let pid = traced(O_TRACESYSGOOD, pause);
            resume(SYSCALL, pid);
            expect_next(pid, Event::Syscall, "a call");
            pid
        }),
        ("an interrupt", || {
            let pid = sleeper();
            must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE");
            must(ptrace(INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
            expect_next(pid, Event::Event(EVENT_STOP), "an interrupt");
            pid
        }),
        ("a group stop listened to", || {
            let pid = sleeper();
            must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE");
            must(kill(pid, SIGSTOP), "kill");
            expect_next(pid, Event::Signal(SIGSTOP), "a stop signal");
            go_on(pid, SIGSTOP);
            expect_next(pid, Event::Group(SIGSTOP), "a group stop");
            resume(LISTEN, pid);
            pid
        }),
        ("the stop of one thread of two", || {
            let pid = traced(O_TRACECLONE, || {
                thread::spawn(pause);
                pause()
            });
            go_on(pid, 0);
            expect_next(pid, Event::Event(EVENT_CLONE), "a thread");
            let tid = message(pid) as Pid;
            expect_next(tid, Event::Signal(SIGSTOP), "the first stop of a thread");
            must(kill(pid, sys::SIGKILL), "kill");
            expect_next(tid, Event::Killed(sys::SIGKILL, false), "the thread");
            pid
        }),
    ];
    for (what, stand) in stands {
        let pid = stand();
        // The last one is dead by now, which a signal does not mind.
        let _ = kill(pid, sys::SIGKILL);
        expect_next(pid, Event::Killed(sys::SIGKILL, false), what);
    }
}

/// Requests for a tracee that another process kills meanwhile work or find
/// nobody, and its end arrives.
fn killed_under_requests() {
    for_a_while(|| {
        let pid = traced(O_TRACESYSGOOD, || loop {
            let _ = call(Sys::getppid, []);
        });
        let killer = sys::spawn(|| {
            thread::sleep(Duration::from_micros(200));
            c_int::from(kill(pid, sys::SIGKILL).is_err())
        });
        loop {
            if ptrace(SYSCALL, pid, 0, 0).is_err() {
                break;
            }
            match next(pid) {
                Event::Syscall => {}
                Event::Killed(sys::SIGKILL, false) => {
                    sys::wait(killer);
                    return;
                }
                other => fail(format!("a tracee about to die did {other:?}")),
            }
            for result in [siginfo(pid).map(drop), peek(pid, 8).map(drop)] {
                if !matches!(result, Ok(()) | Err(raw::ESRCH | raw::EIO)) {
                    fail(format!("a request for it: {result:?}"));
                }
            }
        }
        expect_next(pid, Event::Killed(sys::SIGKILL, false), "its end");
        sys::wait(killer);
    });
}

fn threads_of(pid: Pid) -> Vec<Pid> {
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect()
}

/// A process whose threads come and go, each counting once.
fn restless(counter: &'static AtomicU64) -> Pid {
    sys::spawn(|| {
        end_with_parent();
        loop {
            let threads: Vec<_> = (0..3)
                .map(|_| thread::spawn(|| counter.fetch_add(1, Ordering::Relaxed)))
                .collect();
            for thread in threads {
                let _ = thread.join();
            }
        }
    })
}

/// Attaches to every thread it finds, waits for each, and lets all go.
/// Threads end at any point of this.
fn attach_to_all(pid: Pid, round: u32) {
    let seizes = round.is_multiple_of(2);
    let mut attached = Vec::new();
    for tid in threads_of(pid) {
        let request = if seizes { SEIZE } else { ATTACH };
        match ptrace(request, tid, 0, 0) {
            Ok(_) => attached.push(tid),
            Err(raw::ESRCH | raw::EPERM) => continue,
            Err(errno) => fail(format!("attaching to {tid}: error {errno}")),
        }
        if seizes {
            match ptrace(INTERRUPT, tid, 0, 0) {
                Ok(_) | Err(raw::ESRCH) => {}
                Err(errno) => fail(format!("interrupting {tid}: error {errno}")),
            }
        }
    }
    for tid in attached {
        loop {
            match next(tid) {
                Event::Exited(0) => break,
                Event::Event(EVENT_STOP) | Event::Signal(SIGSTOP) => {
                    must(ptrace(DETACH, tid, 0, 0), "PTRACE_DETACH");
                    break;
                }
                Event::Signal(signal) => go_on(tid, signal),
                other => fail(format!("thread {tid} did {other:?}")),
            }
        }
    }
}

fn threads_come_and_go() {
    let [counter] = shared();
    let pid = restless(counter);
    until_counted("threads start", counter);
    let mut round = 0;
    for_a_while(|| {
        attach_to_all(pid, round);
        round += 1;
    });
    until_counted("threads start after all tracers left", counter);
    expect(tracer_of(pid), 0, "the tracer left");
    put_down(pid);
}

/// Two processes attach to a third over and over. One of them has it at a
/// time.
fn two_tracers() {
    let [counter, owners] = shared();
    let pid = sys::spawn(|| {
        end_with_parent();
        count(counter)
    });
    let tracer = || {
        let mut had = 0;
        for_a_while(|| match ptrace(SEIZE, pid, 0, 0) {
            Ok(_) => {
                expect(owners.fetch_add(1, Ordering::SeqCst), 0, "other tracers");
                must(ptrace(INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
                expect_next(pid, Event::Event(EVENT_STOP), "an interrupt");
                owners.fetch_sub(1, Ordering::SeqCst);
                must(ptrace(DETACH, pid, 0, 0), "PTRACE_DETACH");
                had += 1;
            }
            Err(raw::EPERM) => thread::yield_now(),
            Err(errno) => fail(format!("attaching: error {errno}")),
        });
        c_int::from(had == 0)
    };
    let tracers = [sys::spawn(tracer), sys::spawn(tracer)];
    let idle = tracers.map(|tracer| must(sys::exit_code(sys::wait(tracer)).ok_or(0), "a tracer"));
    // On one processor one may have it whenever the other runs.
    expect(idle != [1, 1], true, "a tracer had it");
    until_counted("the tracee goes on after two tracers", counter);
    put_down(pid);
}

/// Stop signals and `SIGCONT` arrive while a tracer attaches and leaves. The
/// last `SIGCONT` has the process run.
fn stops_meanwhile() {
    let [counter] = shared();
    let pid = sys::spawn(|| {
        end_with_parent();
        count(counter)
    });
    let sender = sys::spawn(|| {
        for_a_while(|| {
            must(kill(pid, SIGSTOP), "kill");
            thread::yield_now();
            must(kill(pid, SIGCONT), "kill");
        });
        0
    });
    let mut seizes = false;
    while matches!(wait_status(sender, sys::WNOHANG), Ok((0, _))) {
        seizes = !seizes;
        let request = if seizes { SEIZE } else { ATTACH };
        must(ptrace(request, pid, 0, 0), "attaching");
        if seizes {
            must(ptrace(INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
        }
        // Whichever stop comes first will do to leave from.
        match next(pid) {
            Event::Signal(_) | Event::Group(_) | Event::Event(EVENT_STOP) => {}
            other => fail(format!("a tracee did {other:?}")),
        }
        must(ptrace(DETACH, pid, 0, 0), "PTRACE_DETACH");
    }
    must(kill(pid, SIGCONT), "kill");
    until_counted("the tracee goes on after SIGCONT", counter);
    put_down(pid);
}

/// Of stop signals and `SIGCONT` in quick succession the last one holds,
/// also while the process is about to act on one before it.
fn last_signal_holds() {
    let [counter] = shared();
    let pid = sys::spawn(|| {
        end_with_parent();
        count(counter)
    });
    for_a_while(|| {
        for signal in [SIGSTOP, SIGCONT, SIGSTOP] {
            must(kill(pid, signal), "kill");
        }
        until("the process stops after SIGCONT", || state_of(pid) == 'T');
        for signal in [SIGCONT, SIGSTOP, SIGCONT] {
            must(kill(pid, signal), "kill");
        }
        until_counted("the process goes on after SIGSTOP", counter);
    });
    put_down(pid);
}

/// Tracers die in the midst of things. The process is none the worse.
fn tracers_die() {
    let [counter] = shared();
    let pid = sys::spawn(|| {
        end_with_parent();
        loop {
            let _ = call(Sys::getppid, []);
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });
    for_a_while(|| {
        let tracer = sys::spawn(|| {
            must(ptrace(SEIZE, pid, 0, O_TRACESYSGOOD), "PTRACE_SEIZE");
            must(ptrace(INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
            expect_next(pid, Event::Event(EVENT_STOP), "an interrupt");
            loop {
                resume(SYSCALL, pid);
                expect_next(pid, Event::Syscall, "a call");
            }
        });
        thread::sleep(Duration::from_millis(2));
        put_down(tracer);
        until("the tracee has no tracer", || tracer_of(pid) == 0);
        until_counted("the tracee goes on", counter);
    });
    put_down(pid);
}

/// A thread runs a new program while the tracer has others of them stand.
fn programs_replace_threads() {
    for _ in 0..10 {
        let pid = traced(O_TRACECLONE | O_TRACEEXEC | O_EXITKILL, || {
            for _ in 0..3 {
                thread::spawn(pause);
            }
            thread::spawn(|| {
                let program = std::ffi::CString::new("/proc/self/exe").unwrap();
                let argument = std::ffi::CString::new("exit").unwrap();
                let argv = [program.as_ptr() as u64, argument.as_ptr() as u64, 0];
                let args = [argv[0], argv.as_ptr() as u64, 0];
                let _ = call(Sys::execve, args);
            });
            pause()
        });
        go_on(pid, 0);
        let mut events = 0;
        loop {
            let (tid, status) = must(wait_status(-1, WALL), "waiting for anyone");
            match Event::decode(status) {
                Event::Event(EVENT_EXEC) => {
                    expect(tid, pid, "whose new program");
                    break;
                }
                Event::Event(EVENT_CLONE) => events += 1,
                Event::Signal(SIGSTOP) => {}
                // A thread that made way for the program.
                Event::Exited(_) | Event::Killed(..) => continue,
                other => fail(format!("thread {tid} did {other:?}")),
            }
            // The program may have done away with it.
            let _ = ptrace(CONT, tid, 0, 0);
        }
        // The last thread may replace the first before that tells of it.
        expect(events >= 3, true, "new threads");
        expect(threads_of(pid), vec![pid], "the threads left");
        go_on(pid, 0);
        expect_next(pid, Event::Exited(0), "the end");
    }
}

fn main() {
    if std::env::args().next().as_deref() == Some("/proc/self/exe") {
        return;
    }
    killed_where_they_stand();
    killed_under_requests();
    threads_come_and_go();
    two_tracers();
    stops_meanwhile();
    tracers_die();
    programs_replace_threads();
    last_signal_holds();
}
