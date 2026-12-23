//! The order of requests: links and what a failure does to them, requests
//! that wait for all before them, completions nobody wants, and timeouts of
//! every kind.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL, ENOENT};
use cases::supervise::until;
use cases::sys;
use cases::uring::{brief, setup, sq, sqe, Op, Ring, Sqe, Time};

const EBADF: i32 = 9;
const ETIME: i32 = 62;
const ECANCELED: i32 = 125;
const EALREADY: i32 = 114;

const ABS: u32 = 1 << 0;
const UPDATE: u32 = 1 << 1;
const BOOTTIME: u32 = 1 << 2;
const REALTIME: u32 = 1 << 3;
const LINK_UPDATE: u32 = 1 << 4;
const ETIME_SUCCESS: u32 = 1 << 5;
const MULTISHOT: u32 = 1 << 6;

const CANCEL_ALL: u32 = 1 << 0;

const LINK: u8 = sqe::IO_LINK;
const HARD: u8 = sqe::IO_HARDLINK;
const DRAIN: u8 = sqe::IO_DRAIN;
const SKIP: u8 = sqe::CQE_SKIP_SUCCESS;

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

fn scratch(name: &str) -> File {
    let path = std::env::temp_dir().join(name);
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create(true).truncate(true);
    must(options.open(path), "open")
}

/// The next `count` completions in the order they came.
fn order(ring: &Ring, count: usize) -> Vec<(u64, i32)> {
    ring.collect(count).iter().map(brief).collect()
}

/// A request that fails.
fn wrong(data: u64) -> Sqe {
    Sqe::new(Op::READ, data).fd(999)
}

fn links() {
    let ring = &Ring::new(64);
    let f = scratch("uring_links");
    let mut back = [0u8; 5];
    ring.start(&[
        Sqe::new(Op::WRITE, 1).on(&f).from(b"hello").with(LINK),
        Sqe::new(Op::FSYNC, 2).on(&f).with(LINK),
        Sqe::new(Op::READ, 3).on(&f).into(&mut back),
    ]);
    expect(order(ring, 3), vec![(1, 5), (2, 0), (3, 5)], "a chain");
    expect(std::hint::black_box(&back), b"hello", "what it wrote");

    // A failure calls the rest of the chain off, and nothing after it.
    ring.start(&[
        Sqe::nop(1).with(LINK),
        wrong(2).with(LINK),
        Sqe::nop(3).with(LINK),
        Sqe::nop(4),
        Sqe::nop(5),
    ]);
    let want = vec![(1, 0), (2, -9), (3, -ECANCELED), (4, -ECANCELED), (5, 0)];
    expect(ring.results(5), want, "a chain that fails");
    // A read that comes back short is a failure too.
    let mut big = [0u8; 10];
    let short = Sqe::new(Op::READ, 1).on(&f).into(&mut big).with(LINK);
    ring.start(&[short, Sqe::nop(2)]);
    expect(
        order(ring, 2),
        vec![(1, 5), (2, -ECANCELED)],
        "a short read",
    );
    // A hard link holds whatever happens.
    ring.start(&[wrong(1).with(HARD), Sqe::nop(2).with(LINK), Sqe::nop(3)]);
    expect(order(ring, 3), vec![(1, -9), (2, 0), (3, 0)], "a hard link");
    // The end of a batch is the end of a chain.
    ring.start(&[wrong(1).with(LINK)]);
    ring.start(&[Sqe::nop(2)]);
    expect(ring.results(2), vec![(1, -9), (2, 0)], "two batches");

    // A link waits for a request that waits.
    let (reader, mut writer) = pipe();
    let mut buf = [0u8; 4];
    let read = Sqe::new(Op::READ, 1).on(&reader).into(&mut buf);
    ring.start(&[read.with(HARD), Sqe::nop(2)]);
    ring.expect_none("a chain whose head waits");
    must(writer.write_all(b"abc"), "write");
    expect(order(ring, 2), vec![(1, 3), (2, 0)], "once it is over");
    // Two chains go their own ways.
    ring.start(&[
        read.with(HARD),
        Sqe::nop(2),
        Sqe::nop(3).with(LINK),
        Sqe::nop(4),
    ]);
    expect(order(ring, 2), vec![(3, 0), (4, 0)], "the second chain");
    must(writer.write_all(b"abcd"), "write");
    expect(order(ring, 2), vec![(1, 4), (2, 0)], "the first");

    // An entry that cannot be read takes its whole chain along.
    let bad = Sqe {
        opcode: 251,
        ..Sqe::nop(2)
    };
    let other = Ring::with(8, setup::SUBMIT_ALL);
    other.start(&[
        Sqe::nop(1).with(LINK),
        bad.with(LINK),
        Sqe::nop(3),
        Sqe::nop(4),
    ]);
    let want = vec![(1, -ECANCELED), (2, -EINVAL), (3, -ECANCELED), (4, 0)];
    expect(other.results(4), want, "a chain with a mistake");
}

/// A chain ends with any call that fails.
fn failures() {
    const CWD: i32 = -100;
    let ring = &Ring::new(8);
    let socket = must(UnixDatagram::unbound(), "socket");
    let path = |op| Sqe::new(op, 1).fd(CWD).at(c"/none/none".as_ptr() as u64, 0);
    let not_aligned = Sqe::new(Op::MADVISE, 1).at(1, 4096);
    for (sqe, error, what) in [
        (path(Op::UNLINKAT), ENOENT, "unlinkat"),
        (path(Op::MKDIRAT), ENOENT, "mkdirat"),
        (path(Op::OPENAT), ENOENT, "openat"),
        (Sqe::new(Op::CLOSE, 1).fd(999), EBADF, "close"),
        (not_aligned, EINVAL, "madvise"),
        (
            Sqe::new(Op::SHUTDOWN, 1).on(&socket).at(0, 9),
            EINVAL,
            "shutdown",
        ),
    ] {
        for flags in [LINK, LINK | sqe::ASYNC] {
            ring.start(&[sqe.with(flags), Sqe::nop(2)]);
            expect(order(ring, 2), vec![(1, -error), (2, -ECANCELED)], what);
        }
    }
}

/// A long chain, of requests done at once and by workers.
fn long_chain() {
    let ring = &Ring::new(64);
    for flags in [0, sqe::ASYNC] {
        let chain: Vec<Sqe> = (0..32)
            .map(|i| Sqe::nop(i).with(flags | if i < 31 { LINK } else { 0 }))
            .collect();
        ring.start(&chain);
        let want: Vec<_> = (0..32).map(|i| (i, 0)).collect();
        expect(order(ring, 32), want, "32 links");
    }
}

/// A chain as long as a ring, each link of which waits and then is over.
fn longest_chain() {
    const LINKS: u64 = 4096;
    let ring = Ring::new(LINKS as u32);
    let none = Time::default();
    let chain: Vec<Sqe> = (0..LINKS)
        .map(|i| timeout(i, &none, 0, 0).with(if i + 1 < LINKS { HARD } else { 0 }))
        .collect();
    ring.start(&chain);
    let want: Vec<_> = (0..LINKS).map(|i| (i, -ETIME)).collect();
    expect(order(&ring, LINKS as usize) == want, true, "4096 links");
}

fn quiet() {
    let ring = &Ring::new(64);
    ring.start(&[Sqe::nop(1).with(SKIP), Sqe::nop(2)]);
    expect(order(ring, 1), vec![(2, 0)], "a success nobody wants");
    ring.expect_none("the success");
    ring.start(&[wrong(1).with(SKIP)]);
    expect(order(ring, 1), vec![(1, -9)], "a failure is told");
    // What a failure calls off is as quiet as it was asked to be.
    ring.start(&[
        wrong(1).with(LINK | SKIP),
        Sqe::nop(2).with(LINK | SKIP),
        Sqe::nop(3).with(SKIP),
    ]);
    expect(order(ring, 1), vec![(1, -9)], "only the first failure");
    ring.expect_none("what was called off");
    ring.start(&[
        wrong(1).with(LINK),
        Sqe::nop(2).with(LINK | SKIP),
        Sqe::nop(3),
    ]);
    let want = vec![(1, -9), (2, -ECANCELED), (3, -ECANCELED)];
    expect(ring.results(3), want, "a quiet one behind a failure");
}

fn drain() {
    let ring = Ring::new(16);
    let (reader, mut writer) = pipe();
    let mut buf = [0u8; 1];
    let read = Sqe::new(Op::READ, 1).on(&reader).into(&mut buf);
    ring.start(&[read, Sqe::nop(2), Sqe::nop(3).with(DRAIN), Sqe::nop(4)]);
    expect(order(&ring, 1), vec![(2, 0)], "what comes before");
    ring.expect_none("what is to come last");
    ring.start(&[Sqe::nop(5)]);
    ring.expect_none("what comes after that");
    must(writer.write_all(b"x"), "write");
    let want = vec![(1, 1), (3, 0), (4, 0), (5, 0)];
    expect(order(&ring, 4), want, "once all are over");
    ring.start(&[Sqe::nop(6).with(DRAIN), Sqe::nop(7)]);
    expect(order(&ring, 2), vec![(6, 0), (7, 0)], "nothing to wait for");

    // A chain waits as a whole, and nothing breaks into it.
    ring.start(&[
        read,
        Sqe::nop(2).with(DRAIN | LINK),
        Sqe::nop(3).with(LINK),
        Sqe::nop(4),
    ]);
    ring.expect_none("a chain that is to come last");
    must(writer.write_all(b"x"), "write");
    let want = vec![(1, 1), (2, 0), (3, 0), (4, 0)];
    expect(order(&ring, 4), want, "the chain");
}

fn since(start: Instant, least: u64, what: &str) {
    let waited = start.elapsed();
    let fits = waited >= Duration::from_millis(least) && waited < Duration::from_secs(8);
    if !fits {
        cases::fail(format!("{what} took {waited:?}"));
    }
}

fn timeout(data: u64, time: &Time, count: u64, flags: u32) -> Sqe {
    Sqe::new(Op::TIMEOUT, data)
        .at(time.address(), 1)
        .off(count)
        .op_flags(flags)
}

fn timeouts() {
    let ring = &Ring::new(64);
    let (short, long) = (Time::millis(20), Time::millis(60_000));
    let start = Instant::now();
    expect(ring.run(timeout(1, &short, 0, 0)), -ETIME, "a timeout");
    since(start, 20, "20 ms");
    let mut brief_time = Box::new(Time::millis(20));
    ring.start(&[timeout(1, &brief_time, 0, 0)]);
    // It was copied.
    brief_time.sec = 99;
    expect(ring.wait().res, -ETIME, "a time that changes");

    // A timeout ends once so many others have.
    ring.start(&[timeout(1, &long, 2, 0)]);
    ring.start(&[Sqe::nop(2)]);
    expect(order(ring, 1), vec![(2, 0)], "one of two");
    ring.expect_none("one is not enough");
    ring.start(&[Sqe::nop(3)]);
    expect(ring.results(2), vec![(1, 0), (3, 0)], "the second");
    // Those with a lower count end first.
    ring.start(&[timeout(1, &long, 3, 0), timeout(2, &long, 1, 0)]);
    ring.start(&[Sqe::nop(3)]);
    expect(ring.results(2), vec![(2, 0), (3, 0)], "the lower count");
    ring.start(&[Sqe::nop(4), Sqe::nop(5)]);
    let seen = ring.results(3);
    expect(seen, vec![(1, 0), (4, 0), (5, 0)], "the higher one");

    // So do others of the submission that makes it.
    ring.start(&[Sqe::nop(3), timeout(1, &long, 2, 0), Sqe::nop(4)]);
    expect(ring.results(3), vec![(1, 0), (3, 0), (4, 0)], "its own");

    // At a moment of a clock.
    for (clock, flags) in [(1, 0), (7, BOOTTIME), (0, REALTIME)] {
        let mut now = Time::default();
        let args = [clock, &raw mut now as u64];
        must(call(Sys::clock_gettime, args), "clock_gettime");
        let nanos = now.nsec + 20_000_000;
        let then = Time {
            sec: now.sec + nanos / 1_000_000_000,
            nsec: nanos % 1_000_000_000,
        };
        let start = Instant::now();
        let got = ring.run(timeout(1, &then, 0, flags | ABS));
        expect(got, -ETIME, "a moment of a clock");
        since(start, 5, "until a moment");
        let past = Time::millis(1);
        let got = ring.run(timeout(1, &past, 0, flags | ABS));
        expect(got, -ETIME, "a moment that has passed");
    }

    // It needs nobody to wait for it.
    std::thread::scope(|scope| {
        scope.spawn(|| ring.start(&[timeout(1, &short, 0, 0)]));
    });
    expect(ring.wait().res, -ETIME, "of a thread that has ended");

    for (sqe, error, what) in [
        (timeout(1, &short, 0, 1 << 12), EINVAL, "its flags"),
        (timeout(1, &short, 0, BOOTTIME | REALTIME), EINVAL, "clocks"),
        (timeout(1, &short, 0, MULTISHOT | ABS), EINVAL, "both"),
        (
            Sqe {
                len: 2,
                ..timeout(1, &short, 0, 0)
            },
            EINVAL,
            "two times",
        ),
        (
            Sqe {
                addr3: 1,
                ..timeout(1, &short, 0, 0)
            },
            EINVAL,
            "a field it has no use for",
        ),
        (
            timeout(1, &Time { sec: -1, nsec: 0 }, 0, 0),
            EINVAL,
            "no time",
        ),
    ] {
        expect(ring.run(sqe), -error, what);
    }
}

/// A timer can fire while the submitting thread is still arming it.
/// Even then, only GETEVENTS may run the deferred completion.
fn deferred_timeouts() {
    let flags = setup::SINGLE_ISSUER | setup::DEFER_TASKRUN | setup::TASKRUN_FLAG;
    let ring = Ring::with(8, flags);
    let now = Time::millis(0);
    for _ in 0..32 {
        ring.start(&[timeout(1, &now, 0, 0)]);
        until("a deferred timeout", || {
            expect(ring.ready(), 0, "no timeout before GETEVENTS");
            ring.flags() & sq::TASKRUN != 0
        });
        expect(ring.wait().res, -ETIME, "the deferred timeout");
    }
}

fn multishot_timeouts() {
    let ring = &Ring::new(64);
    let short = Time::millis(5);
    let start = Instant::now();
    ring.start(&[timeout(1, &short, 3, MULTISHOT)]);
    let seen = ring.collect(3);
    since(start, 15, "three times 5 ms");
    let flags: Vec<_> = seen.iter().map(|cqe| (cqe.res, cqe.has_more())).collect();
    let want = vec![(-ETIME, true), (-ETIME, true), (-ETIME, false)];
    expect(flags, want, "a timeout that goes off three times");
    ring.start(&[timeout(1, &short, 0, MULTISHOT)]);
    for _ in 0..5 {
        let cqe = ring.wait();
        expect((cqe.res, cqe.has_more()), (-ETIME, true), "one of many");
    }
    let remove = Sqe::new(Op::TIMEOUT_REMOVE, 2).at(1, 0);
    ring.start(&[remove]);
    let last = loop {
        let cqe = ring.wait();
        if cqe.user_data == 1 && !cqe.has_more() {
            break cqe.res;
        }
        // A removal does nothing to a timeout that is just going off, and
        // which then goes on.
        if cqe.user_data == 2 && cqe.res != 0 {
            ring.start(&[remove]);
        }
    };
    expect(last, -ECANCELED, "no more of them");
    while ring.peek().is_some() {}

    // With another time it goes off as often as it was to.
    let long = Time::millis(60_000);
    ring.start(&[timeout(1, &long, 2, MULTISHOT)]);
    let update = remove.off(short.address());
    ring.start(&[update.op_flags(UPDATE | ABS)]);
    expect(
        order(ring, 1),
        vec![(2, -EINVAL)],
        "a time of the clock for it",
    );
    ring.start(&[update.op_flags(UPDATE)]);
    expect(order(ring, 1), vec![(2, 0)], "another time for it");
    for has_more in [true, false] {
        let cqe = ring.wait();
        expect((cqe.res, cqe.has_more()), (-ETIME, has_more), "one of two");
    }
}

fn removed_timeouts() {
    let ring = &Ring::new(64);
    let (short, long) = (Time::millis(20), Time::millis(60_000));
    let remove = Sqe::new(Op::TIMEOUT_REMOVE, 9).at(1, 0);
    expect(ring.run(remove), -ENOENT, "no such timeout");
    ring.start(&[timeout(1, &long, 0, 0)]);
    ring.start(&[remove]);
    let want = vec![(1, -ECANCELED), (9, 0)];
    expect(ring.results(2), want, "remove a timeout");
    ring.start(&[timeout(1, &long, 0, 0), remove, remove]);
    let want = vec![(1, -ECANCELED), (9, -ENOENT), (9, 0)];
    expect(ring.results(3), want, "remove it twice");
    let cancel = Sqe::new(Op::ASYNC_CANCEL, 9).at(1, 0);
    let one = timeout(1, &long, 0, 0);
    ring.start(&[one, one, cancel, remove, cancel]);
    let want = vec![
        (1, -ECANCELED),
        (1, -ECANCELED),
        (9, -ENOENT),
        (9, 0),
        (9, 0),
    ];
    expect(ring.results(5), want, "remove two of one name");
    ring.start(&[timeout(1, &long, 0, 0)]);
    let update = remove.off(short.address()).op_flags(UPDATE);
    let start = Instant::now();
    expect(ring.run(update), 0, "another time for it");
    expect(order(ring, 1), vec![(1, -ETIME)], "the updated timeout");
    since(start, 20, "the new time");
    expect(ring.run(update), -ENOENT, "update what is over");
    expect(ring.run(remove.op_flags(1 << 9)), -EINVAL, "its flags");
}

/// A timeout that has run out is there no more to remove, update or cancel,
/// also while its thread has yet to see to the result.
fn spent_timeouts() {
    let flags = setup::SINGLE_ISSUER | setup::DEFER_TASKRUN | setup::TASKRUN_FLAG;
    let ring = &Ring::with(8, flags);
    let run_out = || {
        until("a timeout that runs out", || {
            ring.flags() & sq::TASKRUN != 0
        });
    };
    let (now, short, long) = (Time::millis(0), Time::millis(5), Time::millis(60_000));
    let remove = Sqe::new(Op::TIMEOUT_REMOVE, 9).at(1, 0);
    let update = remove.off(long.address()).op_flags(UPDATE);
    let cancel = Sqe::new(Op::ASYNC_CANCEL, 9).at(1, 0);
    for (late, what) in [(remove, "remove"), (update, "update"), (cancel, "cancel")] {
        ring.start(&[timeout(1, &now, 0, 0)]);
        run_out();
        ring.start(&[late]);
        let want = vec![(9, -ENOENT), (1, -ETIME)];
        expect(order(ring, 2), want, what);

        // Another of the same name is there.
        ring.start(&[timeout(1, &now, 0, 0)]);
        run_out();
        ring.start(&[timeout(1, &long, 0, 0), late]);
        expect(order(ring, 2), vec![(9, 0), (1, -ETIME)], what);
        if what == "update" {
            ring.start(&[remove]);
            expect(order(ring, 1), vec![(9, 0)], "remove the updated one");
        }
        expect(order(ring, 1), vec![(1, -ECANCELED)], what);
    }

    // One that repeats goes on.
    ring.start(&[timeout(1, &short, 0, MULTISHOT)]);
    run_out();
    ring.start(&[remove]);
    let want = vec![(9, -ENOENT), (1, -ETIME)];
    expect(order(ring, 2), want, "remove one that repeats");
    expect(order(ring, 1), vec![(1, -ETIME)], "it goes on");
    run_out();
    ring.start(&[cancel.op_flags(CANCEL_ALL)]);
    let want = vec![(9, 0), (1, -ETIME)];
    expect(order(ring, 2), want, "cancel all of the name");
}

/// A timeout with another time is there for whatever comes behind the update,
/// also in the same submission.
fn updated_at_once() {
    let ring = &Ring::new(16);
    let (short, long) = (Time::millis(20), Time::millis(60_000));
    let timer = timeout(1, &long, 0, 0);
    let remove = Sqe::new(Op::TIMEOUT_REMOVE, 9).at(1, 0);
    let cancel = Sqe::new(Op::ASYNC_CANCEL, 9).at(1, 0);
    let to = |time: &Time| remove.off(time.address()).op_flags(UPDATE);
    for (last, what) in [(remove, "update, remove"), (cancel, "update, cancel")] {
        ring.start(&[timer, to(&long), last]);
        let want = vec![(1, -ECANCELED), (9, 0), (9, 0)];
        expect(ring.results(3), want, what);
    }
    let start = Instant::now();
    ring.start(&[timer, to(&long), to(&short)]);
    let want = vec![(1, -ETIME), (9, 0), (9, 0)];
    expect(ring.results(3), want, "update twice");
    since(start, 20, "the last of two times");

    let (reader, _writer) = pipe();
    let mut buf = [0; 8];
    let read = Sqe::new(Op::READ, 2).on(&reader).into(&mut buf);
    let limit = Sqe::new(Op::LINK_TIMEOUT, 1).at(long.address(), 1);
    let to = |time: &Time| to(time).op_flags(UPDATE | LINK_UPDATE);
    ring.start(&[read.with(LINK), limit]);
    ring.start(&[to(&long), to(&short)]);
    let want = vec![(1, -ETIME), (2, -ECANCELED), (9, 0), (9, 0)];
    expect(ring.results(4), want, "update the limit of a request twice");
}

/// The nanoseconds of a time may be more than a second, but not less than
/// nothing.
fn odd_times() {
    let ring = &Ring::new(8);
    let time = |sec: i64, nsec: i64| Time { sec, nsec };
    let long = time(0, 1_050_000_000);
    let start = Instant::now();
    expect(ring.run(timeout(1, &long, 0, 0)), -ETIME, "1050 ms");
    since(start, 1050, "1050 ms in nanoseconds");
    for wrong in [time(-1, 0), time(1, -1)] {
        let end = ring.run(timeout(1, &wrong, 0, 0));
        expect(end, -EINVAL, "a time before now");
    }
}

/// A timeout that gets another time goes by the clock it had.
fn updated_clocks() {
    let ring = &Ring::new(8);
    let from_now = |more: Duration| {
        let now = must(SystemTime::now().duration_since(UNIX_EPOCH), "the time");
        Time::of(now + more)
    };
    let late = from_now(Duration::from_secs(100));
    let (reader, _writer) = pipe();
    let mut buf = [0; 8];
    let read = Sqe::new(Op::READ, 1).on(&reader).into(&mut buf);
    let limit = Sqe::new(Op::LINK_TIMEOUT, 2).at(late.address(), 1);
    let limit = limit.op_flags(ABS | REALTIME);
    let cases = [
        (vec![timeout(2, &late, 0, ABS | REALTIME)], UPDATE),
        (vec![read.with(LINK), limit], LINK_UPDATE | UPDATE),
    ];
    for (sqes, update) in cases {
        ring.start(&sqes);
        let soon = from_now(Duration::from_millis(50));
        let start = Instant::now();
        let change = Sqe::new(Op::TIMEOUT_REMOVE, 9).at(2, 0);
        let change = change.off(soon.address()).op_flags(update | ABS);
        expect(ring.run(change), 0, "another time on the wall clock");
        let ends = ring.collect(sqes.len());
        since(start, 0, "a timeout on the wall clock");
        let of_timeout = ends.iter().find(|end| end.user_data == 2);
        expect(of_timeout.map(|end| end.res), Some(-ETIME), "it ran out");
    }
}

fn linked_timeouts() {
    let ring = &Ring::new(64);
    let (reader, mut writer) = pipe();
    let (short, long) = (Time::millis(20), Time::millis(60_000));
    let mut buf = [0u8; 4];
    let read = Sqe::new(Op::READ, 1).on(&reader).into(&mut buf).with(LINK);
    let limit = |time: &Time| Sqe::new(Op::LINK_TIMEOUT, 2).at(time.address(), 1);
    ring.start(&[read, limit(&short)]);
    let want = vec![(1, -ECANCELED), (2, -ETIME)];
    expect(ring.results(2), want, "out of time");
    ring.start(&[read, limit(&long)]);
    must(writer.write_all(b"abc"), "write");
    expect(ring.results(2), vec![(1, 3), (2, -ECANCELED)], "in time");
    // A head that is over at once.
    must(writer.write_all(b"abcd"), "write");
    ring.start(&[read, limit(&long)]);
    expect(ring.results(2), vec![(1, 4), (2, -ECANCELED)], "at once");
    // The chain goes on behind it, or does not.
    ring.start(&[read, limit(&short).with(LINK), Sqe::nop(3)]);
    let want = vec![(1, -ECANCELED), (2, -ETIME), (3, -ECANCELED)];
    expect(ring.results(3), want, "what follows a head out of time");
    ring.start(&[read.with(HARD), limit(&short).with(HARD), Sqe::nop(3)]);
    let want = vec![(1, -ECANCELED), (2, -ETIME), (3, 0)];
    expect(ring.results(3), want, "a hard link behind it");
    must(writer.write_all(b"abcd"), "write");
    ring.start(&[read, limit(&long).with(LINK), Sqe::nop(3)]);
    let want = vec![(1, 4), (2, -ECANCELED), (3, 0)];
    expect(ring.results(3), want, "what follows a head in time");

    // Another time for one.
    ring.start(&[read, limit(&long)]);
    let update = Sqe::new(Op::TIMEOUT_REMOVE, 9)
        .at(2, 0)
        .off(short.address())
        .op_flags(UPDATE | LINK_UPDATE);
    let plain = update.op_flags(UPDATE);
    expect(ring.run(plain), -ENOENT, "it is no timeout by itself");
    expect(ring.run(update), 0, "update the timeout of a link");
    let want = vec![(1, -ECANCELED), (2, -ETIME)];
    expect(ring.results(2), want, "the new time");

    expect(ring.run(limit(&short)), -EINVAL, "a timeout of nothing");
    ring.start(&[Sqe::nop(1).with(LINK), limit(&short)]);
    let seen = ring.results(2);
    expect(seen, vec![(1, 0), (2, -ECANCELED)], "the timeout of a nop");
}

/// Whether a timeout breaks the chain it is in.
fn timeouts_in_chains() {
    let ring = &Ring::new(64);
    let short = Time::millis(5);
    ring.start(&[timeout(1, &short, 0, 0).with(LINK), Sqe::nop(2)]);
    let want = vec![(1, -ETIME), (2, -ECANCELED)];
    expect(order(ring, 2), want, "its end is a failure");
    let fine = timeout(1, &short, 0, ETIME_SUCCESS).with(LINK);
    ring.start(&[fine, Sqe::nop(2)]);
    expect(
        order(ring, 2),
        vec![(1, -ETIME), (2, 0)],
        "unless it is not",
    );
    let quiet = timeout(1, &short, 0, ETIME_SUCCESS).with(SKIP);
    ring.start(&[quiet.with(LINK), Sqe::nop(2)]);
    expect(order(ring, 1), vec![(2, 0)], "nor is it told");
    ring.expect_none("a timeout nobody wants to hear of");
}

/// A completion that counts for a timeout even where nobody is told of it.
fn counted() {
    let ring = &Ring::new(64);
    let long = Time::millis(300);
    ring.start(&[timeout(1, &long, 1, 0)]);
    ring.start(&[Sqe::nop(2).with(SKIP)]);
    expect(
        order(ring, 1),
        vec![(1, -ETIME)],
        "a quiet one is not counted",
    );
}

fn cancelled_in_a_worker() {
    let ring = &Ring::new(64);
    let (reader, mut writer) = pipe();
    let mut buf = [0u8; 4];
    let read = Sqe::new(Op::READ, 1)
        .on(&reader)
        .into(&mut buf)
        .with(LINK | sqe::ASYNC);
    let short = Time::millis(20);
    let limit = Sqe::new(Op::LINK_TIMEOUT, 2).at(short.address(), 1);
    ring.start(&[read, limit]);
    let seen = ring.results(2);
    let ends = [seen[0].1, seen[1].1];
    let known = [-ECANCELED, -4, -ETIME, -EALREADY];
    expect(ends.iter().all(|end| known.contains(end)), true, "both end");
    let _ = writer.write_all(b"x");
}

fn main() {
    links();
    failures();
    long_chain();
    longest_chain();
    quiet();
    drain();
    timeouts();
    deferred_timeouts();
    multishot_timeouts();
    removed_timeouts();
    spent_timeouts();
    updated_at_once();
    odd_times();
    updated_clocks();
    linked_timeouts();
    timeouts_in_chains();
    counted();
    cancelled_in_a_worker();
}
