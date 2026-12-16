//! Who hears what of a tracee: its tracer and its parent wait at once, the
//! options that choose among children, and `waitid`, which can look without
//! taking.

use std::ffi::c_int;
use std::thread;

use cases::identity::{expect, must};
use cases::raw::{self, call, Sys};
use cases::supervise::{close, pause, put_down, sleeper, until};
use cases::{sys, trace::*};

const P_PID: u64 = 1;
const CLD_EXITED: c_int = 1;
const CLD_TRAPPED: c_int = 4;
const CLD_STOPPED: c_int = 5;

fn wait_id(pid: Pid, options: c_int) -> Result<SigInfo, i32> {
    let mut info = SigInfo::default();
    let args = [
        P_PID,
        pid as u64,
        &raw mut info as u64,
        options as u32 as u64,
        0,
    ];
    call(Sys::waitid, args).map(|_| std::hint::black_box(info))
}

const WEXITED: c_int = 4;
const NOTHING: Result<(Pid, c_int), i32> = Ok((0, 0));

/// Another process traces a child of the caller. The caller sees neither
/// its stops nor its end before the tracer has.
fn parent_and_tracer() {
    let (pid, go) = waiting(|| {
        raise(SIGUSR2);
        21
    });
    let (read, write) = sys::pipe_pair();
    let (hold, release) = sys::pipe_pair();
    let byte = |fd| {
        let mut byte = 0u8;
        // SAFETY: the buffer has room for the byte.
        unsafe { sys::read(fd, (&raw mut byte).cast(), 1) };
    };
    let tracer = sys::spawn(|| {
        must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE");
        let _ = sys::write_all(write, &[1]);
        expect_next(pid, Event::Signal(SIGUSR2), "a signal");
        let _ = sys::write_all(write, &[1]);
        byte(hold);
        go_on(pid, 0);
        until("the tracee ends", || state_of(pid) == 'Z');
        let _ = sys::write_all(write, &[1]);
        byte(hold);
        expect_next(pid, Event::Exited(21), "its end");
        0
    });
    byte(read);
    let _ = sys::write_all(go, &[1]);
    byte(read);
    let options = sys::WNOHANG | WSTOPPED;
    expect(wait_status(pid, options), NOTHING, "a stop for the tracer");
    let _ = sys::write_all(release, &[1]);
    byte(read);
    expect(wait_status(pid, options), NOTHING, "an end for the tracer");
    let _ = sys::write_all(release, &[1]);
    expect(
        sys::exit_code(sys::wait(pid)),
        Some(21),
        "the end for the parent",
    );
    expect(sys::exit_code(sys::wait(tracer)), Some(0), "the tracer");
    for fd in [go, read, write, hold, release] {
        close(fd);
    }
}

/// A stop of the whole process is the parent's to hear of as well.
fn group_stops() {
    let pid = sleeper();
    let (hold, release) = sys::pipe_pair();
    let (read, write) = sys::pipe_pair();
    let tracer = sys::spawn(|| {
        must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE");
        must(kill(pid, SIGSTOP), "kill");
        expect_next(pid, Event::Signal(SIGSTOP), "a stop signal");
        go_on(pid, SIGSTOP);
        expect_next(pid, Event::Group(SIGSTOP), "a group stop");
        let _ = sys::write_all(write, &[1]);
        let mut byte = 0u8;
        // SAFETY: the buffer has room for the byte.
        unsafe { sys::read(hold, (&raw mut byte).cast(), 1) };
        0
    });
    let mut byte = 0u8;
    // SAFETY: the buffer has room for the byte.
    unsafe { sys::read(read, (&raw mut byte).cast(), 1) };
    let (_, status) = must(wait_status(pid, WSTOPPED), "a group stop");
    expect(
        Event::decode(status),
        Event::Signal(SIGSTOP),
        "a group stop for the parent",
    );
    let _ = sys::write_all(release, &[1]);
    expect(sys::exit_code(sys::wait(tracer)), Some(0), "the tracer");
    // The stop outlives the tracer.
    until("the process is stopped", || state_of(pid) == 'T');
    put_down(pid);
    for fd in [hold, release, read, write] {
        close(fd);
    }
}

/// What `waitid` says of the stops and the end of a tracee, as often as it is
/// asked with `WNOWAIT`.
fn waitid() {
    let pid = traced(O_TRACEEXIT, || {
        raise(SIGUSR2);
        22
    });
    go_on(pid, 0);
    for options in [WNOWAIT, WNOWAIT, 0] {
        let info = must(wait_id(pid, WSTOPPED | options), "waitid");
        let got = (info.signo, info.code, info.pid(), info.status());
        let want = (sys::SIGCHLD, CLD_TRAPPED, pid, SIGUSR2);
        expect(got, want, "a stop");
    }
    let again = must(wait_id(pid, WSTOPPED | sys::WNOHANG), "waitid");
    expect(again.pid(), 0, "a stop that was taken");
    go_on(pid, 0);
    let info = must(wait_id(pid, WSTOPPED), "waitid");
    expect(
        (info.code, info.status()),
        (CLD_TRAPPED, SIGTRAP | EVENT_EXIT << 8),
        "an event",
    );
    go_on(pid, 0);
    for options in [WNOWAIT, 0] {
        let info = must(wait_id(pid, WEXITED | options), "waitid");
        expect((info.code, info.status()), (CLD_EXITED, 22), "the end");
        if options == WNOWAIT {
            let stop = wait_id(pid, WSTOPPED).map(|info| info.pid());
            expect(stop, Err(sys::ECHILD), "stops of a tracee that ended");
        }
    }
    // A child that is not traced is stopped, not trapped.
    let child = sleeper();
    must(kill(child, SIGSTOP), "kill");
    let info = must(wait_id(child, WSTOPPED), "waitid");
    expect((info.code, info.status()), (CLD_STOPPED, SIGSTOP), "a stop");
    must(kill(child, sys::SIGKILL), "kill");
    must(wait_id(child, WEXITED | WNOWAIT), "waitid");
    let stop = wait_id(child, WSTOPPED | WCONTINUED).map(|info| info.pid());
    expect(stop, Err(sys::ECHILD), "stops of a child that ended");
    put_down(child);
}

/// Children that end without `SIGCHLD` take an option to wait for, unless
/// they are traced.
fn clones() {
    let args = [0u64; 5];
    let child = must(call(Sys::clone, args), "clone") as Pid;
    if child == 0 {
        // SAFETY: ends the child.
        unsafe { sys::_exit(3) }
    }
    expect(wait_status(child, 0), Err(sys::ECHILD), "no option");
    let (pid, status) = must(wait_status(child, WCLONE), "__WCLONE");
    expect((pid, Event::decode(status)), (child, Event::Exited(3)), "");
    let normal = sleeper();
    let none = wait_status(normal, WCLONE | sys::WNOHANG);
    expect(none, Err(sys::ECHILD), "__WCLONE for another child");
    expect(wait_status(normal, WALL | sys::WNOHANG), NOTHING, "__WALL");
    must(ptrace(SEIZE, normal, 0, 0), "PTRACE_SEIZE");
    let traced = wait_status(normal, WCLONE | sys::WNOHANG);
    expect(traced, NOTHING, "__WCLONE for a tracee");
    put_down(normal);
}

/// Threads wait for the children and the tracees of each other, unless they
/// ask not to.
fn other_threads() {
    let child = sleeper();
    let seized = sleeper();
    must(ptrace(SEIZE, seized, 0, 0), "PTRACE_SEIZE");
    must(ptrace(INTERRUPT, seized, 0, 0), "PTRACE_INTERRUPT");
    until("the tracee stands", || state_of(seized) == 't');
    let other = thread::spawn(move || {
        for pid in [child, seized] {
            let own = wait_status(pid, WNOTHREAD | WALL | sys::WNOHANG);
            expect(own, Err(sys::ECHILD), "__WNOTHREAD");
        }
        expect(
            ptrace(CONT, seized, 0, 0),
            Err(raw::ESRCH),
            "resuming the tracee of another thread",
        );
        expect(wait_status(child, sys::WNOHANG), NOTHING, "a child");
        expect_next(seized, Event::Event(EVENT_STOP), "a tracee of the process");
    });
    expect(other.join().is_ok(), true, "the other thread");
    let own = wait_status(child, WNOTHREAD | sys::WNOHANG);
    expect(own, NOTHING, "a child of the thread itself");
    put_down(child);
    put_down(seized);
}

/// Waiting for any child finds tracees that are not children.
fn strangers() {
    let (read, write) = sys::pipe_pair();
    let middle = sys::spawn(|| {
        let stranger = sleeper();
        let _ = sys::write_all(write, &stranger.to_ne_bytes());
        pause()
    });
    let mut stranger = [0u8; 4];
    // SAFETY: the buffer has room for the pid.
    unsafe { sys::read(read, stranger.as_mut_ptr().cast(), 4) };
    let stranger = Pid::from_ne_bytes(stranger);
    must(ptrace(ATTACH, stranger, 0, 0), "PTRACE_ATTACH");
    let (pid, status) = must(wait_status(-1, 0), "waiting for anyone");
    expect(
        (pid, Event::decode(status)),
        (stranger, Event::Signal(SIGSTOP)),
        "the stop of an attached process",
    );
    must(kill(stranger, sys::SIGKILL), "kill");
    let (pid, status) = must(wait_status(-1, 0), "waiting for anyone");
    expect(
        (pid, Event::decode(status)),
        (stranger, Event::Killed(sys::SIGKILL, false)),
        "the end of an attached process",
    );
    put_down(middle);
    close(read);
    close(write);
}

fn main() {
    parent_and_tracer();
    group_stops();
    waitid();
    clones();
    other_threads();
    strangers();
}
