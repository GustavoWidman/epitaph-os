//! Tens of thousands of requests that wait for one thing: what each costs
//! must not grow with how many there are.

use std::fs::File;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::{Duration, Instant};

use cases::aio::{self, Context, Iocb};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use cases::sys;
use cases::uring::{enter, register, Op, Ring, Sqe, Time};

const POLLIN: u32 = 1;
/// `FUTEX2_SIZE_U32 | FUTEX2_PRIVATE`
const FUTEX_FLAGS: i32 = 2 | 128;

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

/// A ring with `count` times `sqe` under way.
fn with_many(count: u32, sqe: Sqe) -> Ring {
    let ring = Ring::new(4096);
    fill(&ring, count, sqe);
    ring
}

/// Has `ring` do `sqe` `count` times, which has to wait each time.
fn fill(ring: &Ring, count: u32, sqe: Sqe) {
    let mut left = count;
    while left > 0 {
        let batch = left.min(ring.params.sq_entries);
        (0..batch).for_each(|_| ring.push(sqe));
        left -= must(ring.submit(), "submit");
    }
    expect(ring.peek(), None, "all of them wait");
}

/// Takes the next `count` results.
fn take(ring: &Ring, count: u32) {
    let mut over = 0;
    while over < count {
        must(ring.enter(0, 1, enter::GETEVENTS), "wait");
        while ring.peek().is_some() {
            over += 1;
        }
    }
}

/// Closes `ring`, and waits for what the thread has to do for it.
fn close(ring: Ring) {
    drop(ring);
    must(call(Sys::getpid, []), "getpid");
}

/// Polls that end together, as their pipe has something to read.
fn polls(count: u32) {
    let (reader, mut writer) = pipe();
    let poll = Sqe::new(Op::POLL_ADD, 1).on(&reader).op_flags(POLLIN);
    let ring = with_many(count, poll);
    must(writer.write_all(b"x"), "write");
    take(&ring, count);
    // And those that end with their ring.
    let (reader, _writer) = pipe();
    close(with_many(count, poll.on(&reader)));
}

/// Timeouts that also count results.
fn timeouts(count: u32) {
    let long = Time::millis(1_000_000);
    let timeout = Sqe::new(Op::TIMEOUT, 1).at(long.address(), 1);
    let ring = with_many(count, timeout.off(1 << 30));
    for _ in 0..100 {
        ring.start(&[Sqe::nop(2)]);
        expect(ring.wait().user_data, 2, "a request next to them");
    }
    close(ring);
}

fn futexes(count: u32) {
    let word = 5u32;
    let wait = Sqe {
        addr3: u32::MAX.into(),
        ..Sqe::new(Op::FUTEX_WAIT, 1).fd(FUTEX_FLAGS)
    };
    let wait = wait.at(&raw const word as u64, 0).off(word.into());
    close(with_many(count, wait));
}

/// Jobs that wait for one of a few workers, which wait for good, and are taken
/// back as their ring is closed.
fn jobs(count: u32) {
    let (reader, mut writer) = pipe();
    let (_out, into) = pipe();
    let poll = Sqe::new(Op::POLL_ADD, 1).on(&reader).op_flags(POLLIN);
    let ring = with_many(count, poll);
    let mut most = [4u32, 4];
    let address = most.as_mut_ptr() as u64;
    must(
        ring.register(register::IOWQ_MAX_WORKERS, address, 2),
        "have a few workers",
    );
    // The requests that end leave their places to those that come, from the
    // last to the first: so the ring gets to the newest jobs first.
    must(writer.write_all(b"x"), "write");
    take(&ring, count);
    let (empty, _writer) = pipe();
    let splice = Sqe::new(Op::SPLICE, 2).on(&into).at(u64::MAX, 1);
    let splice = splice.off(u64::MAX).file_index(empty.as_raw_fd() as u32);
    fill(&ring, count, splice);
    close(ring);
}

fn aio_polls(count: u32) {
    let (reader, mut writer) = pipe();
    let context = Context::new(count);
    let poll = Iocb {
        buf: POLLIN.into(),
        ..Iocb::new(aio::POLL, reader.as_raw_fd(), 1)
    };
    let mut polls = vec![poll; count as usize];
    for batch in polls.chunks_mut(1000) {
        expect(context.submit(batch), Ok(batch.len() as u64), "io_submit");
    }
    must(writer.write_all(b"x"), "write");
    must(call(Sys::getpid, []), "getpid");
    must(context.destroy(), "io_destroy");
}

fn main() {
    const FEW: u32 = 4000;
    const MANY: u32 = 32_000;
    type Test = fn(u32);
    let took = |test: Test, count| {
        let start = Instant::now();
        test(count);
        start.elapsed()
    };
    let tests: [(&str, Test); 5] = [
        ("polls", polls),
        ("timeouts", timeouts),
        ("futexes", futexes),
        ("jobs", jobs),
        ("polls of AIO", aio_polls),
    ];
    for (what, test) in tests {
        // Eight times as many take eight times as long, or a few times more
        // where something else disturbs them; 64 times if each looks at all.
        let is_steep = || {
            let (few, many) = (took(test, FEW), took(test, MANY));
            println!("{what}: {few:?} for {FEW}, {many:?} for {MANY}");
            many > few * 30 + Duration::from_millis(10)
        };
        let is_always_steep = (0..3).all(|_| is_steep());
        expect(is_always_steep, false, what);
    }
}
