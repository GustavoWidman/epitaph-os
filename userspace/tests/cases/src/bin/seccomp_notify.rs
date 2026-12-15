//! System calls that a filter leaves to a supervisor: what the listener
//! tells of them, every answer there is, files for the thread that waits,
//! and what becomes of the wait when a signal comes or one side goes.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use cases::filter::*;
use cases::identity::{expect, must};
use cases::raw::{self, call, Sys, EBADF, EBUSY, EINVAL, ENOENT, ENOSYS, EPERM};
use cases::supervise::{
    close, pidfd_open, poll, put_down, ready, shared, until, PATIENCE, POLLHUP, POLLIN, POLLOUT,
};
use cases::trace::kill;
use cases::{fail, sys};

const E2BIG: i32 = 7;
const EINPROGRESS: i32 = 115;

const NEW_LISTENER: u64 = 1 << 3;
const WAIT_KILLABLE_RECV: u64 = 1 << 5;
const GET_NOTIF_SIZES: u64 = 3;

const RECV: u64 = 0xc050_2100;
const SEND: u64 = 0xc018_2101;
const ID_VALID: u64 = 0x4008_2102;
const ADDFD: u64 = 0x4018_2103;
const SET_FLAGS: u64 = 0x4008_2104;

const CONTINUE: u32 = 1;
const ADDFD_SETFD: u32 = 1;
const ADDFD_SEND: u32 = 2;
const O_CLOEXEC: u32 = 0o2000000;

/// `struct seccomp_notif`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Notice {
    id: u64,
    pid: u32,
    flags: u32,
    number: i32,
    arch: u32,
    pc: u64,
    arguments: [u64; 6],
}

/// `struct seccomp_notif_resp`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Response {
    id: u64,
    value: i64,
    error: i32,
    flags: u32,
}

/// `struct seccomp_notif_addfd`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AddFd {
    id: u64,
    flags: u32,
    source: u32,
    at: u32,
    at_flags: u32,
}

fn ioctl(fd: i32, request: u64, argument: u64) -> Result<u64, i32> {
    call(Sys::ioctl, [fd as u64, request, argument])
}

fn receive(listener: i32) -> Result<Notice, i32> {
    let mut notice = Notice::default();
    ioctl(listener, RECV, &raw mut notice as u64)?;
    Ok(std::hint::black_box(notice))
}

/// The next call that the listener tells of.
fn next(listener: i32) -> Notice {
    if poll(listener, POLLIN, PATIENCE) & POLLIN == 0 {
        fail("no call came");
    }
    must(receive(listener), "SECCOMP_IOCTL_NOTIF_RECV")
}

fn respond(listener: i32, response: Response) -> Result<u64, i32> {
    ioctl(listener, SEND, &raw const response as u64)
}

/// Has call `id` return `value`.
fn answer(listener: i32, id: u64, value: i64) {
    let response = Response {
        id,
        value,
        ..Response::default()
    };
    must(respond(listener, response), "SECCOMP_IOCTL_NOTIF_SEND");
}

fn add(listener: i32, request: AddFd) -> Result<i32, i32> {
    ioctl(listener, ADDFD, &raw const request as u64).map(|fd| fd as i32)
}

fn valid(listener: i32, id: u64) -> Result<u64, i32> {
    ioctl(listener, ID_VALID, &raw const id as u64)
}

/// A child that leaves `getppid` to this process, then does `child`; and the
/// listener.
fn supervised(flags: u64, child: impl FnOnce() -> c_int) -> (sys::Pid, i32) {
    let (read, write) = sys::pipe_pair();
    let (wait, go) = sys::pipe_pair();
    let pid = sys::spawn(|| {
        no_new_privs();
        let ops = only(Sys::getppid, USER_NOTIF);
        let listener = must(add_filter(NEW_LISTENER | flags, &ops), "a listener");
        sys::write_all(write, &listener.to_ne_bytes()).unwrap();
        // Until this process has the listener as well.
        close(go);
        let _ = sys::read_to_end(wait);
        [read, write, wait].into_iter().for_each(close);
        child()
    });
    let mut listener = [0u8; 8];
    // SAFETY: the buffer is as long as it says.
    let got = unsafe { sys::read(read, listener.as_mut_ptr().cast(), 8) };
    expect(got, 8, "the descriptor of the listener");
    let pidfd = must(pidfd_open(pid, 0), "pidfd_open");
    let number = u64::from_ne_bytes(listener);
    let listener = must(
        call(Sys::pidfd_getfd, [pidfd as u64, number, 0]),
        "pidfd_getfd",
    );
    [read, write, wait, go, pidfd].into_iter().for_each(close);
    (pid, listener as i32)
}

fn ask() -> Result<u64, i32> {
    call(Sys::getppid, [])
}

fn done(pid: sys::Pid) {
    expect(sys::wait(pid), 0, "the end of the supervised process");
}

fn answers() {
    let parent = std::process::id() as u64;
    let (pid, listener) = supervised(0, || {
        let asked = call(Sys::getppid, [1, 2, 3, 4, 5, u64::MAX]);
        expect(asked, Ok(123), "a value");
        expect(ask(), Err(EPERM), "an error");
        expect(ask(), Err(5), "a value that is an error");
        expect(ask(), Ok(parent), "a call that goes on");
        expect(ask(), Ok(0), "nothing");
        0
    });
    let notice = next(listener);
    let arguments = [1, 2, 3, 4, 5, u64::MAX];
    let said = (
        notice.pid,
        notice.flags,
        notice.number,
        notice.arch,
        notice.arguments,
    );
    let want = (
        pid as u32,
        0,
        Sys::getppid.number() as i32,
        OWN_ARCH,
        arguments,
    );
    expect(said, want, "the call");
    if notice.pc == 0 {
        fail("no instruction pointer");
    }
    expect(valid(listener, notice.id), Ok(0), "its id");
    answer(listener, notice.id, 123);
    let responses = [
        (-i64::from(0), -EPERM, 0),
        (-5, 0, 0),
        (0, 0, CONTINUE),
        (0, 0, 0),
    ];
    for (value, error, flags) in responses {
        let response = Response {
            id: next(listener).id,
            value,
            error,
            flags,
        };
        expect(respond(listener, response), Ok(0), "an answer");
    }
    done(pid);
    close(listener);
}

fn readiness() {
    let (pid, listener) = supervised(0, || {
        let _ = ask();
        // A process that has the filter as well.
        let child = sys::spawn(|| {
            let _ = ask();
            0
        });
        sys::wait(child)
    });
    expect(
        poll(listener, POLLIN | POLLOUT, PATIENCE),
        POLLIN,
        "a call to take",
    );
    let first = must(receive(listener), "the call");
    expect(
        ready(listener, POLLIN | POLLOUT),
        POLLOUT,
        "a call to answer",
    );
    answer(listener, first.id, 0);
    let second = next(listener);
    expect(second.id, first.id + 1, "the next id");
    if second.pid == first.pid {
        fail("the child of a supervised process is not supervised");
    }
    expect(
        ready(listener, POLLIN | POLLOUT) & POLLHUP,
        0,
        "two that have the filter",
    );
    answer(listener, second.id, 0);
    expect(
        poll(listener, 0, PATIENCE),
        POLLHUP,
        "nobody that has the filter",
    );
    expect(receive(listener), Err(ENOENT), "a call that will not come");
    done(pid);
    close(listener);
}

fn refusals() {
    let (pid, listener) = supervised(0, || c_int::from(ask() != Ok(7) || ask() != Ok(8)));
    let mut full = Notice {
        flags: 1,
        ..Notice::default()
    };
    let result = ioctl(listener, RECV, &raw mut full as u64);
    expect(result, Err(EINVAL), "a buffer that is not empty");
    expect(
        ioctl(listener, RECV, 8),
        Err(raw::EFAULT),
        "a buffer nowhere",
    );
    let id = next(listener).id;
    let send = |id, value, error, flags| {
        let response = Response {
            id,
            value,
            error,
            flags,
        };
        respond(listener, response)
    };
    expect(send(id + 9, 0, 0, 0), Err(ENOENT), "no such call");
    expect(send(id, 0, 0, 2), Err(EINVAL), "an unknown flag");
    expect(
        send(id, 1, 0, CONTINUE),
        Err(EINVAL),
        "a value that nobody gets",
    );
    expect(
        send(id, 0, 1, CONTINUE),
        Err(EINVAL),
        "an error that nobody gets",
    );
    expect(valid(listener, id + 9), Err(ENOENT), "no such id");
    expect(
        ioctl(listener, 0x2105, 0),
        Err(EINVAL),
        "an unknown request",
    );
    expect(ioctl(listener, SET_FLAGS, 1), Ok(0), "the flag there is");
    expect(
        ioctl(listener, SET_FLAGS, 2),
        Err(EINVAL),
        "the flag there is not",
    );
    let mut byte = 0u8;
    // SAFETY: the buffer is as long as it says.
    let read = unsafe { sys::read(listener, (&raw mut byte).cast(), 1) };
    expect((read, sys::errno()), (-1, EINVAL), "a read");
    expect(send(id, 7, 0, 0), Ok(0), "an answer");
    // One that nobody has taken yet is not there to answer.
    expect(poll(listener, POLLIN, PATIENCE), POLLIN, "the next call");
    expect(send(id, 7, 0, 0), Err(ENOENT), "the call before");
    expect(send(id + 1, 7, 0, 0), Err(EINPROGRESS), "a call not taken");
    expect(valid(listener, id + 1), Err(ENOENT), "its id");
    let notice = must(receive(listener), "the call");
    answer(listener, notice.id, 8);
    done(pid);
    close(listener);
}

fn installs() {
    let mut sizes = [0u16; 3];
    let result = call(Sys::seccomp, [GET_NOTIF_SIZES, 0, &raw mut sizes as u64]);
    expect(result, Ok(0), "SECCOMP_GET_NOTIF_SIZES");
    expect(std::hint::black_box(sizes), [80, 24, 64], "the sizes");
    let result = call(Sys::seccomp, [GET_NOTIF_SIZES, 1, &raw mut sizes as u64]);
    expect(result, Err(EINVAL), "a flag");
    let action = USER_NOTIF;
    let result = call(
        Sys::seccomp,
        [GET_ACTION_AVAIL, 0, &raw const action as u64],
    );
    expect(result, Ok(0), "SECCOMP_RET_USER_NOTIF is there");
    let child = sys::spawn(|| {
        no_new_privs();
        let ops = only(Sys::getppid, USER_NOTIF);
        let install = |flags| add_filter(flags, &ops);
        expect(
            install(NEW_LISTENER | TSYNC),
            Err(EINVAL),
            "two kinds of results",
        );
        expect(
            install(WAIT_KILLABLE_RECV),
            Err(EINVAL),
            "nobody to wait for",
        );
        expect(install(0), Ok(0), "a filter without a listener");
        expect(ask(), Err(ENOSYS), "nobody to ask");
        let listener = must(install(NEW_LISTENER | TSYNC | TSYNC_ESRCH), "a listener") as i32;
        let cloexec = call(Sys::fcntl, [listener as u64, 1]);
        expect(cloexec, Ok(1), "a listener closes on exec");
        let link = std::fs::read_link(format!("/proc/self/fd/{listener}")).unwrap();
        expect(link.to_str(), Some("anon_inode:seccomp notify"), "its name");
        expect(install(NEW_LISTENER), Err(EBUSY), "a second listener");
        close(listener);
        expect(ask(), Err(ENOSYS), "a listener that is closed");
        must(install(NEW_LISTENER), "a listener after another");
        0
    });
    done(child);
}

/// Who waits does not wait for a supervisor that is gone.
fn gone() {
    for taken in [false, true] {
        let (pid, listener) = supervised(0, || {
            // Only the supervisor has it open then.
            (3..20).for_each(close);
            c_int::from(ask() != Err(ENOSYS))
        });
        match taken {
            true => drop(next(listener)),
            false => drop(poll(listener, POLLIN, PATIENCE)),
        }
        close(listener);
        done(pid);
    }
}

fn files() {
    let (source, other) = sys::pipe_pair();
    let (pid, listener) = supervised(0, || {
        const FD: i32 = 50;
        const F_GETFD: u64 = 1;
        let byte = |fd: i32| {
            let mut byte = 0u8;
            // SAFETY: the buffer is as long as it says.
            let got = unsafe { sys::read(fd, (&raw mut byte).cast(), 1) };
            (got, byte)
        };
        let fd = must(ask(), "a descriptor") as i32;
        expect(byte(fd), (1, b'a'), "a file that came before the answer");
        expect(byte(FD), (1, b'b'), "a file at a place of its own");
        expect(call(Sys::fcntl, [FD as u64, F_GETFD]), Ok(1), "its flag");
        expect(call(Sys::fcntl, [fd as u64, F_GETFD]), Ok(0), "no flag");
        let fd = must(ask(), "a descriptor as the answer") as i32;
        expect(byte(fd), (1, b'c'), "that file");
        // No room for more.
        let limit = [10u64, 10];
        must(
            call(Sys::prlimit64, [0, 7, limit.as_ptr() as u64, 0]),
            "prlimit",
        );
        for fd in 0..10 {
            // SAFETY: fills the table.
            let _ = call(Sys::fcntl, [0, 0, fd]);
        }
        c_int::from(ask() != Ok(1))
    });
    sys::write_all(other, b"abc").unwrap();
    let id = next(listener).id;
    let request = |flags, at, at_flags| AddFd {
        id,
        flags,
        source: source as u32,
        at,
        at_flags,
    };
    expect(
        add(listener, request(4, 0, 0)),
        Err(EINVAL),
        "an unknown flag",
    );
    expect(
        add(listener, request(0, 5, 0)),
        Err(EINVAL),
        "a place without the flag",
    );
    expect(add(listener, request(0, 0, 1)), Err(EINVAL), "another flag");
    let mut missing = request(0, 0, 0);
    missing.source = 999;
    expect(add(listener, missing), Err(EBADF), "no such file");
    let mut elsewhere = request(0, 0, 0);
    elsewhere.id += 9;
    expect(add(listener, elsewhere), Err(ENOENT), "no such call");
    let sized = |size: u64, extra: u64| {
        let request = [id, u64::from(source as u32) << 32, 0, extra];
        let kind = ADDFD & !(0x3fff << 16) | size << 16;
        ioctl(listener, kind, request.as_ptr() as u64)
    };
    expect(sized(16, 0), Err(EINVAL), "a structure too small");
    expect(sized(32, 1), Err(E2BIG), "a structure that says more");
    let fd = must(sized(32, 0), "a larger structure") as i32;
    let place = add(listener, request(ADDFD_SETFD, 50, O_CLOEXEC));
    expect(place, Ok(50), "a place of its own");
    // The same file goes to it under another descriptor each time.
    let again = must(add(listener, request(0, 0, 0)), "a file");
    if again == fd {
        fail(format!("two files at {fd}"));
    }
    let far = add(listener, request(ADDFD_SETFD, i32::MAX as u32, 0));
    expect(far, Err(EBADF), "a place past the limit");
    answer(listener, id, i64::from(fd));

    let mut request = request(ADDFD_SEND, 0, 0);
    request.id = next(listener).id;
    let sent = must(add(listener, request), "a file as the answer");
    if sent <= again {
        fail(format!("the third file is at {sent}"));
    }
    // The thread may not have come around to it yet.
    let late = add(listener, request);
    if late != Err(ENOENT) && late != Err(EINPROGRESS) {
        fail(format!("an answer after the answer: {late:?}"));
    }

    request.id = next(listener).id;
    expect(add(listener, request), Err(raw::EMFILE), "no room");
    expect(
        valid(listener, request.id),
        Ok(0),
        "a call that still waits",
    );
    answer(listener, request.id, 1);
    done(pid);
    [listener, source, other].into_iter().for_each(close);
}

static CAUGHT: AtomicU64 = AtomicU64::new(0);

extern "C" fn count(_: c_int) {
    CAUGHT.fetch_add(1, Ordering::SeqCst);
}

/// A signal takes the call back, which starts over or fails.
fn interrupted() {
    for (flags, want) in [(sys::SA_RESTART, Ok(5)), (0, Err(sys::EINTR))] {
        for taken in [false, true] {
            let (pid, listener) = supervised(0, || {
                sys::set_handler(sys::SIGUSR1, count as *const () as usize, flags);
                expect(ask(), want, "a call that a signal interrupted");
                expect(CAUGHT.load(Ordering::SeqCst), 1, "the handler");
                0
            });
            let mut old = None;
            match taken {
                true => old = Some(next(listener).id),
                false => drop(poll(listener, POLLIN, PATIENCE)),
            }
            must(kill(pid, sys::SIGUSR1), "kill");
            if let Some(id) = old {
                until("the call is gone", || valid(listener, id) == Err(ENOENT));
                let response = Response {
                    id,
                    ..Response::default()
                };
                expect(respond(listener, response), Err(ENOENT), "a late answer");
            }
            if want.is_ok() {
                if !taken {
                    // The first try may still be there.
                    thread::sleep(Duration::from_millis(10));
                }
                answer(listener, next(listener).id, 5);
            }
            done(pid);
            close(listener);
        }
    }
}

/// Once a supervisor has it, only `SIGKILL` takes the call back, if the
/// filter says so.
fn patient() {
    let step = &shared::<1>()[0];
    let (pid, listener) = supervised(WAIT_KILLABLE_RECV, || {
        sys::set_handler(sys::SIGUSR1, count as *const () as usize, 0);
        expect(ask(), Err(sys::EINTR), "a call that nobody took");
        step.store(1, Ordering::SeqCst);
        expect(ask(), Ok(6), "a call that somebody took");
        expect(CAUGHT.load(Ordering::SeqCst), 2, "the handler");
        step.store(2, Ordering::SeqCst);
        ask().map_or(1, |_| 1)
    });
    poll(listener, POLLIN, PATIENCE);
    must(kill(pid, sys::SIGUSR1), "kill");
    until("the call fails", || step.load(Ordering::SeqCst) == 1);
    let id = next(listener).id;
    must(kill(pid, sys::SIGUSR1), "kill");
    thread::sleep(Duration::from_millis(20));
    expect(
        valid(listener, id),
        Ok(0),
        "a call that waits through a signal",
    );
    answer(listener, id, 6);
    let last = next(listener).id;
    expect(step.load(Ordering::SeqCst), 2, "where the process is");
    put_down(pid);
    expect(
        valid(listener, last),
        Err(ENOENT),
        "the call of one that is gone",
    );
    close(listener);
}

/// Many threads and two supervisors.
fn crowd() {
    const THREADS: u64 = 6;
    const CALLS: u64 = 100;
    let (pid, listener) = supervised(0, || {
        let threads: Vec<_> = (0..THREADS)
            .map(|_| {
                thread::spawn(|| {
                    for n in 0..CALLS {
                        expect(call(Sys::getppid, [n]), Ok(n + 1), "a call among many");
                    }
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| c_int::from(thread.join().is_err()))
            .sum()
    });
    let supervisors: Vec<_> = (0..2)
        .map(|_| {
            thread::spawn(move || {
                let mut count = 0u64;
                while let Ok(notice) = receive(listener) {
                    answer(listener, notice.id, notice.arguments[0] as i64 + 1);
                    count += 1;
                }
                count
            })
        })
        .collect();
    let counts = supervisors.into_iter().map(|thread| thread.join().unwrap());
    expect(counts.sum(), THREADS * CALLS, "the calls");
    done(pid);
    close(listener);
}

fn main() {
    installs();
    answers();
    readiness();
    refusals();
    gone();
    files();
    interrupted();
    patient();
    crowd();
}
