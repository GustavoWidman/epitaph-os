//! Requests that wait: polls that fire once, many times or on a level, and
//! every way to call a request off.

use std::fs::File;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use cases::ev;
use cases::identity::{expect, must};
use cases::raw::{EALREADY, EBADF, EINVAL, ENOENT};
use cases::sys;
use cases::uring::{register, setup, sq, sqe, Op, Ring, Sqe, Time};

const ECANCELED: i32 = 125;

const IN: u32 = 0x1;
const OUT: u32 = 0x4;
const HUP: u32 = 0x10;
const RDHUP: u32 = 0x2000;
/// `EPOLLET` and `EPOLLEXCLUSIVE`
const EDGE: u32 = 1 << 31;

const MULTI: u32 = 1 << 0;
const UPDATE_EVENTS: u32 = 1 << 1;
const UPDATE_DATA: u32 = 1 << 2;
const LEVEL: u32 = 1 << 3;

const ALL: u32 = 1 << 0;
const BY_FD: u32 = 1 << 1;
const ANY: u32 = 1 << 2;
const BY_SLOT: u32 = 1 << 3;
const BY_DATA: u32 = 1 << 4;
const BY_OP: u32 = 1 << 5;

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

fn eventfd() -> File {
    // SAFETY: it returns a new descriptor.
    unsafe { File::from(OwnedFd::from_raw_fd(ev::eventfd(0, 0))) }
}

fn poll(data: u64, file: &File, events: u32) -> Sqe {
    Sqe::new(Op::POLL_ADD, data).on(file).op_flags(events)
}

fn multi(data: u64, file: &File, events: u32) -> Sqe {
    Sqe {
        len: MULTI,
        ..poll(data, file, events)
    }
}

fn cancel(data: u64, flags: u32) -> Sqe {
    Sqe::new(Op::ASYNC_CANCEL, 99).at(data, 0).op_flags(flags)
}

fn add(eventfd: &mut File, count: u64) {
    must(eventfd.write_all(&count.to_ne_bytes()), "write an eventfd");
}

fn polls(flags: u32) {
    let ring = &Ring::with(64, flags);
    let (mut reader, mut writer) = pipe();
    expect(ring.run(poll(1, &writer, OUT)), OUT as i32, "room to write");
    ring.start(&[poll(1, &reader, IN)]);
    ring.expect_none("nothing to read");
    must(writer.write_all(b"x"), "write");
    let cqe = ring.wait();
    expect((cqe.res, cqe.has_more()), (IN as i32, false), "readable");
    expect(ring.run(poll(1, &reader, IN)), IN as i32, "and still");
    must(reader.read_exact(&mut [0]), "read");
    ring.start(&[poll(1, &reader, OUT)]);
    ring.expect_none("a pipe to read is never writable");
    drop(writer);
    expect(ring.wait().res, HUP as i32, "unasked, the end");
    let (near, far) = must(UnixStream::pair(), "socketpair");
    must(far.shutdown(Shutdown::Write), "shutdown");
    let half = Sqe::new(Op::POLL_ADD, 1).on(&near).op_flags(IN);
    expect(ring.run(half), (IN | RDHUP) as i32, "half of the end");
    expect(
        ring.run(Sqe::new(Op::POLL_ADD, 1).fd(999)),
        -EBADF,
        "nothing to poll",
    );
    let wrong = Sqe {
        len: 1 << 7,
        ..poll(1, &reader, IN)
    };
    expect(ring.run(wrong), -EINVAL, "its flags");
    let f = must(File::open("/proc/self/exe"), "open a file");
    let ready = ring.run(poll(1, &f, IN | OUT));
    expect(ready, (IN | OUT) as i32, "a file is always ready");
}

fn multishot(flags: u32) {
    let ring = &Ring::with(64, flags);
    let mut f = eventfd();
    ring.start(&[multi(1, &f, IN)]);
    for round in 0..5u64 {
        ring.expect_none("between events");
        add(&mut f, round + 1);
        let cqe = ring.wait();
        let got = (cqe.user_data, cqe.res, cqe.has_more());
        expect(got, (1, IN as i32, true), "one of many");
    }
    let remove = Sqe::new(Op::POLL_REMOVE, 9).at(1, 0);
    ring.start(&[remove]);
    let seen = ring.results(2);
    expect(seen, vec![(1, -ECANCELED), (9, 0)], "remove a poll");
    expect(ring.run(remove), -ENOENT, "remove it twice");
    // What is ready before the poll starts is the first event.
    ring.start(&[multi(1, &f, IN | EDGE)]);
    expect(ring.wait().has_more(), true, "ready from the start");
    ring.expect_none("no second event");
    ring.start(&[remove]);
    ring.results(2);
    must(f.read_exact(&mut [0; 8]), "read an eventfd");

    // The end of a pipe is an event like any other.
    let (reader, writer) = pipe();
    drop(writer);
    ring.start(&[multi(1, &reader, IN)]);
    let cqe = ring.wait();
    expect((cqe.res, cqe.has_more()), (HUP as i32, true), "the end");
    ring.start(&[remove]);
    let seen = ring.results(2);
    expect(seen, vec![(1, -ECANCELED), (9, 0)], "it went on");

    let level = Sqe {
        len: MULTI | LEVEL,
        ..poll(1, &f, IN)
    };
    expect(ring.run(level), -EINVAL, "level and multishot");
}

fn updates() {
    let ring = &Ring::new(64);
    let (mut reader, mut writer) = pipe();
    ring.start(&[multi(1, &reader, OUT)]);
    let update = Sqe {
        len: UPDATE_EVENTS | MULTI,
        ..Sqe::new(Op::POLL_REMOVE, 9).at(1, 0).op_flags(IN)
    };
    expect(ring.run(update), 0, "other events");
    must(writer.write_all(b"x"), "write");
    let cqe = ring.wait();
    expect((cqe.user_data, cqe.res), (1, IN as i32), "the new events");
    must(reader.read_exact(&mut [0]), "read");
    let rename = Sqe {
        len: UPDATE_DATA,
        op_flags: 0,
        off: 7,
        ..update
    };
    expect(ring.run(rename), 0, "another name");
    must(writer.write_all(b"x"), "write");
    expect(ring.wait().user_data, 7, "the new name");
    expect(ring.run(rename), -ENOENT, "the old one is gone");
    ring.start(&[cancel(7, 0)]);
    let seen = ring.results(2);
    expect(seen, vec![(7, -ECANCELED), (99, 0)], "cancel a poll");
}

/// Requests told apart by their name, their file or their operation.
fn cancels(flags: u32) {
    let ring = &Ring::with(64, flags);
    let (reader, writer) = pipe();
    let (other, _other_writer) = pipe();
    let mut bufs = [[0u8; 1]; 4];
    let mut read =
        |data: u64, file: &File, at: usize| Sqe::new(Op::READ, data).on(file).into(&mut bufs[at]);
    let a = read(1, &reader, 0);
    let b = read(1, &reader, 1);
    let c = read(2, &other, 2);
    let p = poll(3, &reader, IN);

    expect(ring.run(cancel(1, 0)), -ENOENT, "nothing to cancel");
    let vague = Sqe {
        len: 22,
        ..cancel(1, 0)
    };
    expect(
        ring.run(vague),
        -ENOENT,
        "an operation it is not to look at",
    );
    ring.start(&[a, c]);
    ring.start(&[cancel(1, 0)]);
    let seen = ring.results(2);
    expect(seen, vec![(1, -ECANCELED), (99, 0)], "by its name");
    ring.start(&[a, b]);
    ring.start(&[cancel(1, ALL)]);
    let want = vec![(1, -ECANCELED), (1, -ECANCELED), (99, 2)];
    expect(ring.results(3), want, "all of a name");
    let by_fd = Sqe::new(Op::ASYNC_CANCEL, 99).on(&reader);
    ring.start(&[a, p]);
    ring.start(&[by_fd.op_flags(BY_FD | ALL)]);
    let want = vec![(1, -ECANCELED), (3, -ECANCELED), (99, 2)];
    expect(ring.results(3), want, "all of a file");
    ring.start(&[a, p]);
    let by_op = Sqe {
        len: Op::POLL_ADD as u32,
        ..cancel(0, BY_OP)
    };
    ring.start(&[by_op]);
    let want = vec![(3, -ECANCELED), (99, 0)];
    expect(ring.results(2), want, "by its operation");
    ring.start(&[Sqe {
        addr: 2,
        ..by_fd.op_flags(BY_FD | BY_DATA)
    }]);
    let seen = ring.results(1);
    expect(seen, vec![(99, -ENOENT)], "a name on another file");
    ring.start(&[cancel(0, ANY)]);
    let want = vec![(1, -ECANCELED), (2, -ECANCELED), (99, 2)];
    expect(ring.results(3), want, "whatever there is");
    expect(ring.run(cancel(0, ANY)), 0, "none is left");
    expect(ring.run(cancel(0, ALL)), 0, "none of a name is left");
    expect(ring.run(cancel(0, 1 << 14)), -EINVAL, "its flags");
    let file_of_nothing = Sqe::new(Op::ASYNC_CANCEL, 99).fd(999);
    let got = ring.run(file_of_nothing.op_flags(BY_FD));
    expect(got, -EBADF, "a descriptor that is closed");

    // A timeout, and what is linked to a request that is called off.
    let long = Time::millis(60_000);
    let timeout = Sqe::new(Op::TIMEOUT, 4).at(long.address(), 1);
    ring.start(&[timeout.with(sqe::IO_LINK), Sqe::nop(5)]);
    ring.start(&[cancel(4, 0)]);
    let want = vec![(4, -ECANCELED), (5, -ECANCELED), (99, 0)];
    expect(ring.results(3), want, "a timeout and its link");
    drop(writer);
}

fn registered() {
    let ring = &Ring::new(64);
    let (reader, _writer) = pipe();
    must(
        ring.register_all(register::FILES, &[reader.as_raw_fd()]),
        "register a file",
    );
    let mut buf = [0u8; 1];
    let read = Sqe::new(Op::READ, 1).slot(0).into(&mut buf);
    ring.start(&[read]);
    let by_slot = Sqe::new(Op::ASYNC_CANCEL, 99).fd(0);
    ring.start(&[by_slot.op_flags(BY_FD | BY_SLOT)]);
    let seen = ring.results(2);
    expect(seen, vec![(1, -ECANCELED), (99, 0)], "by its slot");
    must(
        ring.register(register::UNREGISTER_FILES, 0, 0),
        "unregister the file",
    );
}

/// `struct io_uring_sync_cancel_reg`
#[repr(C)]
#[derive(Default)]
struct Sync {
    addr: u64,
    fd: i32,
    flags: u32,
    timeout: Time,
    opcode: u8,
    pad: [u8; 7],
    pad2: [u64; 3],
}

/// `IORING_REGISTER_SYNC_CANCEL`, which returns once the request is over.
fn synchronous() {
    let ring = &Ring::new(64);
    let (reader, _writer) = pipe();
    let mut buf = [0u8; 1];
    let call = |ring: &Ring, data: u64, flags: u32, nsec: i64| {
        let arg = Sync {
            addr: data,
            flags,
            timeout: Time { sec: -1, nsec },
            ..Sync::default()
        };
        ring.register(register::SYNC_CANCEL, &raw const arg as u64, 1)
    };
    let nothing = call(ring, 1, 0, -1);
    expect(nothing, Err(ENOENT), "nothing to cancel");
    ring.start(&[Sqe::new(Op::READ, 1).on(&reader).into(&mut buf)]);
    expect(call(ring, 1, 0, -1), Ok(0), "cancel and wait");
    expect(ring.wait().res, -ECANCELED, "the request");
    let read = Sqe::new(Op::READ, 1).on(&reader).into(&mut buf);
    ring.start(&[read.with(sqe::ASYNC)]);
    std::thread::sleep(Duration::from_millis(5));
    expect(call(ring, 1, 0, -1), Ok(0), "one a worker may have");
    let end = ring.wait().res;
    expect([-ECANCELED, -4].contains(&end), true, "how it ends");
    let wrong = call(ring, 1, 1 << 12, -1);
    expect(wrong, Err(EINVAL), "its flags");
}

/// A request that a timeout calls off while it waits in a worker.
fn in_workers() {
    let ring = &Ring::new(64);
    let (reader, _writer) = pipe();
    let mut buf = [0u8; 1];
    let read = Sqe::new(Op::READ, 1).on(&reader).into(&mut buf);
    ring.start(&[read.with(sqe::ASYNC)]);
    std::thread::sleep(Duration::from_millis(10));
    ring.start(&[cancel(1, 0)]);
    let seen = ring.results(2);
    let known = [0, -EALREADY];
    expect(known.contains(&seen[1].1), true, "what the cancel says");
    expect(
        [-ECANCELED, -4].contains(&seen[0].1),
        true,
        "what became of it",
    );
}

/// Many polls of one file, all of them told.
fn many() {
    let ring = &Ring::new(64);
    let mut f = eventfd();
    for batch in 0..8u64 {
        let polls: Vec<_> = (0..32).map(|i| poll(batch * 32 + i, &f, IN)).collect();
        ring.start(&polls);
    }
    add(&mut f, 1);
    let want: Vec<_> = (0..256).map(|i| (i, IN as i32)).collect();
    expect(ring.results(256), want, "256 polls");
}

/// A ring can wait for another, and for itself being closed.
fn rings() {
    let ring = &Ring::new(64);
    let other = Ring::new(4);
    let watch = Sqe::new(Op::POLL_ADD, 1).on(&other).op_flags(IN);
    ring.start(&[watch]);
    ring.expect_none("an idle ring");
    other.start(&[Sqe::nop(1)]);
    expect(ring.wait().res, IN as i32, "a ring with a completion");
    other.collect(1);
    // Closed with requests that poll each other.
    let third = Ring::new(4);
    third.start(&[Sqe::new(Op::POLL_ADD, 1).on(&other).op_flags(IN)]);
    other.start(&[Sqe::new(Op::POLL_ADD, 1).on(&third).op_flags(IN)]);
    other.start(&[Sqe::new(Op::POLL_ADD, 2).on(&other).op_flags(IN)]);
}

/// Rings that poll each other for as long as they can tell each other
/// something new.
fn circles() {
    let (one, other) = (Ring::new(64), Ring::new(64));
    let watch = |ring: &Ring| Sqe {
        len: MULTI,
        ..Sqe::new(Op::POLL_ADD, 1).on(ring).op_flags(IN)
    };
    one.start(&[watch(&other)]);
    other.start(&[watch(&one)]);
    one.start(&[Sqe::nop(2)]);
    let cqe = other.wait();
    expect((cqe.user_data, cqe.res), (1, IN as i32), "the other hears");
    let seen = one.results(2);
    expect(seen, vec![(1, IN as i32), (2, 0)], "and is heard");
}

/// Thousands of requests under way, each called off by its name.
fn crowd() {
    const BATCH: u64 = 64;
    const BATCHES: u64 = 64;
    let ring = &Ring::new(2 * BATCH as u32);
    let (reader, _writer) = pipe();
    for first in (0..BATCHES).map(|batch| batch * BATCH) {
        let polls: Vec<_> = (first..first + BATCH)
            .map(|name| poll(name, &reader, IN))
            .collect();
        ring.start(&polls);
    }
    ring.expect_none("nothing to read");
    for first in (0..BATCHES).rev().map(|batch| batch * BATCH) {
        let names = first..first + BATCH;
        let cancels: Vec<_> = names
            .clone()
            .map(|name| Sqe {
                user_data: u64::MAX,
                ..cancel(name, 0)
            })
            .collect();
        ring.start(&cancels);
        let ended = names.map(|name| (name, -ECANCELED));
        let want: Vec<_> = ended.chain((0..BATCH).map(|_| (u64::MAX, 0))).collect();
        expect(ring.results(want.len()), want, "each of them");
    }
}

/// Work that only the thread that waits does.
fn deferred() {
    let flags = setup::SINGLE_ISSUER | setup::DEFER_TASKRUN | setup::TASKRUN_FLAG;
    let ring = Ring::with(64, flags);
    let mut f = eventfd();
    ring.start(&[poll(1, &f, IN)]);
    add(&mut f, 1);
    expect(ring.peek(), None, "nothing happens by itself");
    expect(ring.flags() & sq::TASKRUN, sq::TASKRUN, "there is work");
    expect(ring.wait().res, IN as i32, "until somebody waits");
    expect(ring.flags() & sq::TASKRUN, 0, "it is done");
}

fn main() {
    for flags in [0, setup::SINGLE_ISSUER | setup::DEFER_TASKRUN] {
        polls(flags);
        multishot(flags);
        cancels(flags);
    }
    updates();
    registered();
    synchronous();
    in_workers();
    many();
    rings();
    circles();
    crowd();
    deferred();
}
