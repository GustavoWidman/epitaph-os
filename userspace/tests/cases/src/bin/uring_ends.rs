// standalone: Executes itself through /proc/self/exe.
//! What becomes of requests when their ring is closed, their thread or
//! process ends, the program is replaced or forks, on every CPU at once.

use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::{Duration, Instant};

use cases::aio::{Context, Iocb, FSYNC};
use cases::identity::{expect, must};
use cases::net::{PollFd, POLLERR};
use cases::raw::{self, call, Sys, EEXIST, EINTR};
use cases::sys;
use cases::uring::{enter, register, setup, sqe, Op, Ring, Sqe, Time};

const ECANCELED: i32 = 125;

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

/// Whether every reader of `writer` is gone, which takes a moment.
fn is_abandoned(writer: &File) -> bool {
    let mut fd = PollFd {
        fd: writer.as_raw_fd(),
        ..PollFd::default()
    };
    let time = Time::millis(5000);
    // The work that ends a request may interrupt the wait.
    loop {
        let args = [&raw mut fd as u64, 1, time.address(), 0, 0];
        match call(Sys::ppoll, args) {
            Err(EINTR) => {}
            Ok(found) => return found == 1 && fd.revents & POLLERR != 0,
            Err(error) => cases::fail(format!("ppoll: errno {error}")),
        }
    }
}

/// A read of `reader` that waits for good, in memory that is never freed.
fn endless(reader: &File, flags: u8) -> Sqe {
    let buf = Box::leak(Box::new([0u8; 8]));
    Sqe::new(Op::READ, 1).on(reader).into(buf).with(flags)
}

/// Closing the last descriptor of a ring ends its requests, which let go of
/// their files.
fn closed() {
    for flags in [0, sqe::ASYNC] {
        let (reader, writer) = pipe();
        let ring = Ring::new(8);
        let copy = must(ring.fd.try_clone(), "dup");
        ring.start(&[endless(&reader, flags), endless(&reader, flags)]);
        let long = Time::millis(100_000);
        ring.start(&[Sqe::new(Op::TIMEOUT, 2).at(long.address(), 1)]);
        // A worker looks for the file only once it begins.
        std::thread::sleep(Duration::from_millis(if flags == 0 { 0 } else { 20 }));
        drop(reader);
        drop(ring);
        // SAFETY: the pipe is open.
        let written = (&writer).write(b"x");
        expect(written.is_ok(), true, "a copy of the ring keeps it");
        drop(copy);
        expect(is_abandoned(&writer), true, "the requests are gone");
    }
}

/// The end of a thread leaves what it asked for to be done.
fn threads() {
    let ring = Ring::new(8);
    let (reader, mut writer) = pipe();
    std::thread::scope(|scope| {
        scope.spawn(|| ring.start(&[endless(&reader, 0)]));
    });
    must(writer.write_all(b"left"), "write");
    let end = ring.wait();
    let known = [4, -ECANCELED];
    expect(
        known.contains(&end.res),
        true,
        "a read of a thread that ended",
    );
}

/// But what comes of it is for that thread alone to ask for, if the ring
/// defers its work: the results stay away.
fn issuers() {
    let ring = Ring::with(
        8,
        setup::SINGLE_ISSUER | setup::DEFER_TASKRUN | setup::R_DISABLED,
    );
    let (reader, mut writer) = pipe();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            must(ring.register(register::ENABLE_RINGS, 0, 0), "enable");
            ring.start(&[endless(&reader, 0)]);
        });
    });
    must(writer.write_all(b"left"), "write");
    std::thread::sleep(Duration::from_millis(20));
    expect(ring.ready(), 0, "a result");
    let asked = ring.enter(0, 1, enter::GETEVENTS);
    expect(asked, Err(EEXIST), "asking for it");
    drop(ring);
    drop(reader);
    expect(is_abandoned(&writer), true, "the request is gone");
}

/// A process that ends takes its requests along.
fn exits() {
    for flags in [0, sqe::ASYNC] {
        let (reader, writer) = pipe();
        let child = sys::spawn(|| {
            let ring = Ring::new(8);
            ring.start(&[endless(&reader, flags)]);
            std::mem::forget(ring);
            5
        });
        expect(sys::exit_code(sys::wait(child)), Some(5), "it ends");
        drop(reader);
        expect(is_abandoned(&writer), true, "its request is gone");
    }
}

/// Nor can requests that keep every worker busy for good hold up what AIO is
/// to finish first.
fn behind_workers() {
    let path = "/tmp/uring-ends-fifo";
    let name = CString::new(path).expect("no zero in it");
    let fifo = [raw::CWD, raw::at(&name), 0o010644, 0];
    must(call(Sys::mknodat, fifo), "mkfifo");
    for kills in [false, true] {
        let child = sys::spawn(|| {
            let ring = Ring::new(64);
            let open = Sqe::new(Op::OPENAT, 1).fd(-100).at(raw::at(&name), 0);
            ring.start(&[open.with(sqe::ASYNC); 64]);
            std::thread::sleep(Duration::from_millis(20));
            let file = must(File::create("/tmp/uring-ends-synced"), "create");
            let context = Context::new(8);
            let sync = &mut [Iocb::new(FSYNC, file.as_raw_fd(), 1)];
            expect(context.submit(sync), Ok(1), "fsync");
            if kills {
                std::process::abort();
            }
            std::mem::forget(ring);
            3
        });
        let status = sys::wait(child);
        let ended = (sys::exit_code(status), sys::term_signal(status));
        let want = if kills {
            (None, Some(6))
        } else {
            (Some(3), None)
        };
        expect(ended, want, "it ends");
    }
    must(std::fs::remove_file(path), "remove");
}

/// So does one that becomes another program.
fn execs() {
    let (reader, mut writer) = pipe();
    let child = sys::spawn(|| {
        let ring = Ring::new(8);
        ring.start(&[endless(&reader, 0), endless(&reader, sqe::ASYNC)]);
        let error = Command::new("/proc/self/exe").arg("sleep").exec();
        eprintln!("exec: {error}");
        1
    });
    drop(reader);
    expect(
        is_abandoned(&writer),
        true,
        "the new program has no requests",
    );
    let _ = writer.write_all(b"x");
    expect(sys::exit_code(sys::wait(child)), Some(6), "it runs");
}

/// The requests of a ring stay with the process that made them after a fork,
/// and the child may use the ring by itself.
fn forks() {
    let ring = Ring::new(8);
    let (reader, mut writer) = pipe();
    ring.start(&[endless(&reader, 0)]);
    let child = sys::spawn(|| {
        ring.start(&[Sqe::nop(2)]);
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    expect(ring.wait().user_data, 2, "what the child submitted");
    must(writer.write_all(b"parent"), "write");
    expect(ring.wait().res, 6, "what the parent did");
}

/// A thread waits in a ring that another closes.
fn closed_while_waiting() {
    let ring = Ring::new(8);
    let (reader, mut writer) = pipe();
    ring.start(&[endless(&reader, 0)]);
    let fd = ring.as_raw_fd();
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| ring.enter(0, 1, enter::GETEVENTS));
        std::thread::sleep(Duration::from_millis(20));
        // SAFETY: the descriptor is closed here alone.
        unsafe { sys::close(fd) };
        must(writer.write_all(b"late"), "write");
        let waited = waiter.join().unwrap_or(Ok(9));
        expect(waited, Ok(0), "the wait goes on without a descriptor");
    });
    std::mem::forget(ring);
}

/// Rings made, used and closed on every CPU at once, with requests in every
/// state: some are over, some are called off, some are a worker's.
fn races() {
    let until = Instant::now() + Duration::from_millis(600);
    std::thread::scope(|scope| {
        for seed in 0..4u64 {
            scope.spawn(move || {
                let mut random = seed + 1;
                while Instant::now() < until {
                    random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                    race(random >> 33);
                }
            });
        }
    });
}

fn race(random: u64) {
    let flags = match random % 4 {
        0 => setup::SINGLE_ISSUER | setup::DEFER_TASKRUN,
        1 => setup::COOP_TASKRUN,
        2 => setup::SQPOLL,
        _ => 0,
    };
    let ring = Ring::with(16, flags);
    let (reader, mut writer) = pipe();
    let mut bufs = [[0u8; 8]; 4];
    let reads: Vec<Sqe> = bufs
        .iter_mut()
        .map(|buf| Sqe::new(Op::READ, 1).on(&reader).into(buf))
        .collect();
    let short = Time {
        sec: 0,
        nsec: 20_000,
    };
    let timeout = Sqe::new(Op::TIMEOUT, 2).at(short.address(), 1);
    let limit = Sqe::new(Op::LINK_TIMEOUT, 3).at(short.address(), 1);
    ring.push_all(&[
        reads[0],
        reads[1].with(sqe::ASYNC),
        timeout,
        reads[2].with(sqe::IO_LINK),
        limit,
        Sqe::nop(4).with(sqe::IO_DRAIN),
        reads[3],
    ]);
    let _ = ring.enter(7, 0, enter::SQ_WAKEUP);
    std::thread::scope(|scope| {
        if random & 16 != 0 {
            scope.spawn(|| writer.write_all(b"some text"));
        }
        if random & 32 != 0 {
            let all = Sqe::new(Op::ASYNC_CANCEL, 9).op_flags(4);
            ring.push(all);
            let _ = ring.enter(1, 1, enter::GETEVENTS | enter::SQ_WAKEUP);
        }
    });
    // The buffers live on until nothing can write to them.
    let cancel = Sqe::new(Op::ASYNC_CANCEL, 9).op_flags(4);
    if random & 64 != 0 {
        ring.push(cancel);
        let _ = ring.enter(1, 0, enter::SQ_WAKEUP);
    }
    drop((ring, reader));
    must(
        match is_abandoned(&writer) {
            true => Ok(()),
            false => Err("a request holds the pipe"),
        },
        "close a busy ring",
    );
}

fn main() {
    if std::env::args().nth(1).is_some() {
        let mut none = [0; 1];
        let _ = File::open("/dev/null").and_then(|mut f| f.read(&mut none));
        std::process::exit(6);
    }
    sys::set_handler(sys::SIGPIPE, sys::SIG_IGN, 0);
    closed();
    threads();
    issuers();
    exits();
    behind_workers();
    execs();
    forks();
    closed_while_waiting();
    races();
}
