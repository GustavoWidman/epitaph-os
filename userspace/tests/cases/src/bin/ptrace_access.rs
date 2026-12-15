//! Who may trace whom: credentials, the dumpable mark, the scope of Yama
//! with the exceptions a process makes, and the same question asked by
//! `process_vm_readv`, `pidfd_getfd` and `/proc/<pid>/mem`. Then what
//! `ptrace` refuses whoever asks.

use std::ffi::c_int;
use std::fs;

use cases::identity::{become_user, expect, must};
use cases::raw::{self, call, Sys};
use cases::supervise::{pause, pidfd_open, put_down, sleeper};
use cases::{fail, sys, trace::*};

const SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";
const PR_SET_DUMPABLE: u64 = 4;
const PR_SET_PTRACER: u64 = 0x5961_6d61;

fn set_scope(scope: &str) {
    if let Err(err) = fs::write(SCOPE, scope) {
        fail(format!("writing {scope} to {SCOPE}: {err}"));
    }
}

/// The word that others read of a process.
static WORD: u64 = 0x1122_3344;

fn reads_memory(pid: Pid) -> Result<u64, i32> {
    let mut word = 0u64;
    let local = [&raw mut word as u64, 8];
    let remote = [&raw const WORD as u64, 8];
    let args = [
        pid as u64,
        local.as_ptr() as u64,
        1,
        remote.as_ptr() as u64,
        1,
        0,
    ];
    call(Sys::process_vm_readv, args).map(|_| std::hint::black_box(word))
}

fn takes_file(pid: Pid) -> Result<(), i32> {
    let pidfd = must(pidfd_open(pid, 0), "pidfd_open");
    let result = call(Sys::pidfd_getfd, [pidfd as u64, 0, 0]);
    cases::supervise::close(pidfd);
    result.map(|fd| cases::supervise::close(fd as c_int))
}

fn opens_memory(pid: Pid) -> Result<(), i32> {
    let opened = fs::File::open(format!("/proc/{pid}/mem"));
    opened
        .map(drop)
        .map_err(|err| err.raw_os_error().unwrap_or(0))
}

/// What each way into `pid` says to the caller.
fn expect_all(pid: Pid, allowed: bool, what: &str) {
    let wanted = |errno: i32| if allowed { Ok(()) } else { Err(errno) };
    let attached = ptrace(SEIZE, pid, 0, 0).map(drop);
    expect(
        attached,
        wanted(raw::EPERM),
        &format!("{what}: PTRACE_SEIZE"),
    );
    if attached.is_ok() {
        must(ptrace(INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
        expect_next(pid, Event::Event(EVENT_STOP), "an interrupt");
        must(ptrace(DETACH, pid, 0, 0), "PTRACE_DETACH");
    }
    let read = reads_memory(pid);
    let word = wanted(raw::EPERM).map(|()| WORD);
    expect(read, word, &format!("{what}: process_vm_readv"));
    expect(
        takes_file(pid),
        wanted(raw::EPERM),
        &format!("{what}: pidfd_getfd"),
    );
    expect(
        opens_memory(pid),
        wanted(raw::EACCES),
        &format!("{what}: /proc/<pid>/mem"),
    );
}

/// Becomes user `uid`, which marks the process and its children as if it ran
/// a setuid program, and takes the mark away.
fn become_dumpable(uid: u32) {
    become_user(uid, uid, &[]);
    must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "PR_SET_DUMPABLE");
}

/// Runs `check` as user `uid` without capabilities.
fn as_user(uid: u32, check: impl FnOnce()) {
    let child = sys::spawn(|| {
        become_dumpable(uid);
        check();
        0
    });
    if sys::exit_code(sys::wait(child)) != Some(0) {
        fail(format!("the checks of user {uid} failed"));
    }
}

/// A process of user `uid` that ran `setup` and sleeps.
fn process_of(uid: u32, setup: impl FnOnce()) -> Pid {
    let (read, write) = sys::pipe_pair();
    let pid = sys::spawn(|| {
        cases::supervise::end_with_parent();
        become_dumpable(uid);
        setup();
        let _ = sys::write_all(write, &[1]);
        pause()
    });
    let mut byte = 0u8;
    // SAFETY: the buffer has room for the byte.
    unsafe { sys::read(read, (&raw mut byte).cast(), 1) };
    cases::supervise::close(read);
    cases::supervise::close(write);
    pid
}

fn credentials() {
    set_scope("0");
    let theirs = process_of(1000, || {});
    let marked = process_of(1000, || {
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 0]), "PR_SET_DUMPABLE");
    });
    as_user(1000, || {
        expect_all(theirs, true, "the same user");
        expect_all(marked, false, "a process that is not dumpable");
    });
    as_user(1001, || expect_all(theirs, false, "another user"));
    expect_all(marked, true, "root");
    put_down(theirs);
    put_down(marked);
}

/// A process may name who traces it: here one that has the same parent.
fn names_its_tracer() {
    let (read, write) = sys::pipe_pair();
    let tracer = sys::spawn(|| {
        let mut target = [0u8; 4];
        // SAFETY: the buffer has room for the pid.
        unsafe { sys::read(read, target.as_mut_ptr().cast(), 4) };
        let target = Pid::from_ne_bytes(target);
        expect(
            ptrace(SEIZE, target, 0, 0),
            Ok(0),
            "a tracer that was named",
        );
        0
    });
    let target = sys::spawn(|| {
        must(
            call(Sys::prctl, [PR_SET_PTRACER, tracer as u64]),
            "PR_SET_PTRACER",
        );
        let _ = sys::write_all(write, &own_tid().to_ne_bytes());
        pause()
    });
    expect(sys::wait(tracer), 0, "a tracer that was named");
    put_down(target);
    cases::supervise::close(read);
    cases::supervise::close(write);
}

fn scopes() {
    set_scope("1");
    let stranger = process_of(1000, || {});
    let open = process_of(1000, || {
        must(
            call(Sys::prctl, [PR_SET_PTRACER, u64::MAX]),
            "PR_SET_PTRACER",
        );
    });
    let closed = process_of(1000, || {
        must(
            call(Sys::prctl, [PR_SET_PTRACER, u64::MAX]),
            "PR_SET_PTRACER",
        );
        must(call(Sys::prctl, [PR_SET_PTRACER, 0]), "PR_SET_PTRACER");
    });
    as_user(1000, || {
        expect_all(stranger, false, "a process that is not below the tracer");
        expect_all(open, true, "a process that lets anyone");
        expect_all(closed, false, "a process that took that back");
        let child = sleeper();
        expect_all(child, true, "a child");
        put_down(child);
        names_its_tracer();
        let nobody = call(Sys::prctl, [PR_SET_PTRACER, 4_000_000]);
        expect(nobody, Err(raw::EINVAL), "naming nobody");
    });
    expect_all(stranger, true, "root");
    set_scope("2");
    as_user(1000, || {
        expect_all(open, false, "scope 2 for a user");
        let child = sys::spawn(|| match ptrace(TRACEME, 0, 0, 0) {
            Err(raw::EPERM) => 0,
            _ => 1,
        });
        expect(sys::wait(child), 0, "PTRACE_TRACEME in scope 2");
        let write = fs::write(SCOPE, "0").map_err(|err| err.raw_os_error());
        expect(write, Err(Some(raw::EACCES)), "setting the scope as a user");
    });
    expect_all(stranger, true, "scope 2 for root");
    let bad = fs::write(SCOPE, "4").map_err(|err| err.raw_os_error());
    expect(bad, Err(Some(raw::EINVAL)), "a scope there is not");
    expect(
        fs::read_to_string(SCOPE).unwrap_or_default(),
        "2\n".to_owned(),
        "the scope",
    );
    set_scope("1");
    for pid in [stranger, open, closed] {
        put_down(pid);
    }
}

/// What `ptrace` says to requests that make no sense.
fn refusals() {
    let pid = sleeper();
    expect(ptrace(ATTACH, 4_000_000, 0, 0), Err(raw::ESRCH), "nobody");
    expect(ptrace(ATTACH, own_tid(), 0, 0), Err(raw::EPERM), "itself");
    expect(ptrace(SEIZE, pid, 1, 0), Err(raw::EIO), "an address");
    expect(
        ptrace(SEIZE, pid, 0, 1 << 30),
        Err(raw::EIO),
        "an option there is not",
    );
    expect(
        ptrace(CONT, pid, 0, 0),
        Err(raw::ESRCH),
        "a process not traced",
    );
    expect(
        ptrace(INTERRUPT, pid, 0, 0),
        Err(raw::ESRCH),
        "a process not traced",
    );
    expect(
        ptrace(KILL, pid, 0, 0),
        Err(raw::ESRCH),
        "a process not traced",
    );
    must(ptrace(SEIZE, pid, 0, 0), "PTRACE_SEIZE");
    expect(
        ptrace(SEIZE, pid, 0, 0),
        Err(raw::EPERM),
        "a process traced already",
    );
    let other = sys::spawn(|| match ptrace(ATTACH, pid, 0, 0) {
        Err(raw::EPERM) => c_int::from(ptrace(CONT, pid, 0, 0) != Err(raw::ESRCH)),
        _ => 2,
    });
    expect(sys::wait(other), 0, "a second tracer");
    expect(
        ptrace(SETOPTIONS, pid, 0, 0),
        Err(raw::ESRCH),
        "a thread that runs",
    );
    must(ptrace(INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
    expect_next(pid, Event::Event(EVENT_STOP), "an interrupt");
    expect(
        ptrace(SETOPTIONS, pid, 0, 1 << 30),
        Err(raw::EINVAL),
        "an option there is not",
    );
    expect(
        ptrace(CONT, pid, 0, 65),
        Err(raw::EIO),
        "a signal there is not",
    );
    expect(
        ptrace(DETACH, pid, 0, 65),
        Err(raw::EIO),
        "a signal there is not",
    );
    expect(
        ptrace(0x7777, pid, 0, 0),
        Err(raw::EIO),
        "a request there is not",
    );
    expect(
        ptrace(GETSIGINFO, pid, 0, 8),
        Err(raw::EFAULT),
        "a bad address",
    );
    expect(
        ptrace(GETEVENTMSG, pid, 0, 8),
        Err(raw::EFAULT),
        "a bad address",
    );
    must(
        ptrace(SETOPTIONS, pid, 0, O_SUSPEND_SECCOMP),
        "PTRACE_O_SUSPEND_SECCOMP",
    );
    must(ptrace(KILL, pid, 0, 0), "PTRACE_KILL");
    expect_next(pid, Event::Killed(sys::SIGKILL, false), "its end");
    // A zombie is past tracing.
    let gone = sys::spawn(|| 0);
    cases::supervise::until("the child ends", || state_of(gone) == 'Z');
    expect(ptrace(ATTACH, gone, 0, 0), Err(raw::EPERM), "a zombie");
    sys::wait(gone);
    let twice = sys::spawn(|| {
        must(ptrace(TRACEME, 0, 0, 0), "PTRACE_TRACEME");
        c_int::from(ptrace(TRACEME, 0, 0, 0) != Err(raw::EPERM))
    });
    expect_next(twice, Event::Exited(0), "PTRACE_TRACEME twice");
}

fn main() {
    credentials();
    scopes();
    refusals();
}
