//! Rings whose submission queue a thread of the kernel watches, so that a
//! program submits without a call.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::raw::{EINVAL, EPERM};
use cases::sys;
use cases::uring::{enter, set_up, setup, sq, Op, Params, Ring, Sqe};

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

fn polled(idle: u32, flags: u32) -> Ring {
    let params = Params {
        sq_thread_idle: idle,
        ..Params::flags(setup::SQPOLL | flags)
    };
    must(Ring::create(32, params), "a ring with a poller")
}

/// Waits without a call until `done`.
fn watch(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        if start.elapsed() > Duration::from_secs(8) {
            cases::fail(format!("{what} never happened"));
        }
        std::thread::yield_now();
    }
}

/// What a program does that finds the poller asleep.
fn wake(ring: &Ring) {
    if ring.flags() & sq::NEED_WAKEUP != 0 {
        must(ring.enter(0, 0, enter::SQ_WAKEUP), "wake the poller");
    }
}

fn without_a_call() {
    let ring = polled(2000, 0);
    let (reader, mut writer) = pipe();
    for round in 0..200u64 {
        ring.push_all(&[Sqe::nop(round), Sqe::nop(round + 1000)]);
        wake(&ring);
        watch("two nops", || ring.ready() == 2);
        let want = vec![(round, 0), (round + 1000, 0)];
        expect(ring.results(2), want, "two nops");
    }
    // One that waits, and goes on while nobody looks.
    let mut buf = [0u8; 8];
    ring.push(Sqe::new(Op::READ, 1).on(&reader).into(&mut buf));
    wake(&ring);
    watch("the entry is taken", || ring.unsubmitted() == 0);
    must(writer.write_all(b"poller"), "write");
    watch("a read", || ring.ready() == 1);
    expect(ring.wait().res, 6, "a read by the poller");
    expect(&std::hint::black_box(&buf)[..6], b"poller", "what it read");
    // Files of the program, opened after the ring was made.
    let f = must(File::open("/proc/self/exe"), "open a file");
    let mut buf = [0u8; 4];
    ring.push(Sqe::new(Op::READ, 1).on(&f).into(&mut buf));
    wake(&ring);
    expect(ring.wait().res, 4, "a file of the program");
}

fn falls_asleep() {
    let ring = polled(10, 0);
    for round in 0..3 {
        watch("the poller falls asleep", || {
            ring.flags() & sq::NEED_WAKEUP != 0
        });
        // It looks once more after it has said so.
        std::thread::sleep(Duration::from_millis(5));
        ring.push(Sqe::nop(round));
        std::thread::sleep(Duration::from_millis(20));
        expect(ring.peek(), None, "nobody looks");
        let woken = ring.enter(1, 1, enter::SQ_WAKEUP | enter::GETEVENTS);
        expect(woken, Ok(1), "wake it and wait");
        expect(ring.wait().user_data, round, "the nop");
    }
}

/// A program that fills the queue waits for room in it.
fn waits_for_room() {
    let ring = polled(50, 0);
    let mut sent = 0u64;
    let mut seen = 0u64;
    while seen < 5000 {
        while sent < 5000 && ring.unsubmitted() < 32 && sent - seen < 64 {
            ring.push(Sqe::nop(sent));
            sent += 1;
        }
        let flags = enter::SQ_WAKEUP | enter::SQ_WAIT;
        must(ring.enter(1, 0, flags), "wait for room");
        while let Some(cqe) = ring.peek() {
            expect(cqe.user_data, seen, "in order");
            seen += 1;
        }
    }
}

/// Two rings with one poller.
fn shared() {
    let first = polled(1000, 0);
    let params = Params {
        sq_thread_idle: 1000,
        wq_fd: first.as_raw_fd() as u32,
        ..Params::flags(setup::SQPOLL | setup::ATTACH_WQ)
    };
    let second = must(Ring::create(8, params), "share a poller");
    for round in 0..50 {
        first.push(Sqe::nop(round));
        second.push(Sqe::nop(round + 100));
        wake(&first);
        wake(&second);
        expect(first.wait().user_data, round, "the first");
        expect(second.wait().user_data, round + 100, "the second");
    }
    drop(first);
    second.push(Sqe::nop(7));
    wake(&second);
    expect(second.wait().user_data, 7, "the second alone");
}

fn pinned() {
    let params = Params {
        sq_thread_cpu: 0,
        sq_thread_idle: 10,
        ..Params::flags(setup::SQPOLL | setup::SQ_AFF)
    };
    let ring = must(Ring::create(8, params), "a poller on CPU 0");
    ring.push(Sqe::nop(1));
    wake(&ring);
    expect(ring.wait().user_data, 1, "a nop");
    let mut params = Params {
        sq_thread_cpu: 9999,
        ..params
    };
    let nowhere = set_up(8, &mut params).err();
    expect(nowhere, Some(EINVAL), "a CPU that is not there");
}

/// Another thread of the program may wait for what the poller does, and the
/// program may end while the poller is busy.
fn ends() {
    let child = sys::spawn(|| {
        let ring = polled(5000, 0);
        let (reader, _writer) = pipe();
        let mut buf = [0u8; 1];
        ring.push(Sqe::new(Op::READ, 1).on(&reader).into(&mut buf));
        for round in 0..20 {
            ring.push(Sqe::nop(round));
        }
        wake(&ring);
        7
    });
    expect(sys::exit_code(sys::wait(child)), Some(7), "it ends");
    // Killed by a signal, with a thread inside a wait.
    let child = sys::spawn(|| {
        let ring = polled(5000, 0);
        std::thread::scope(|scope| {
            scope.spawn(|| ring.enter(0, 1, enter::GETEVENTS));
            std::thread::sleep(Duration::from_millis(10));
            std::process::abort()
        })
    });
    expect(sys::term_signal(sys::wait(child)), Some(6), "it is killed");
}

fn threads() {
    static SEEN: AtomicU32 = AtomicU32::new(0);
    let ring = polled(100, 0);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..1000 {
                ring.wait();
                SEEN.fetch_add(1, Ordering::Release);
            }
        });
        for round in 0..1000 {
            watch("room in the queue", || {
                wake(&ring);
                ring.unsubmitted() < 32
            });
            ring.push(Sqe::nop(round));
            wake(&ring);
        }
    });
    expect(SEEN.load(Ordering::Acquire), 1000, "all of them");
}

fn main() {
    without_a_call();
    falls_asleep();
    waits_for_room();
    shared();
    pinned();
    ends();
    threads();
    let _ = (EPERM, pipe().0.read(&mut []));
}
