//! What a program may have the kernel keep for its rings: requests and
//! results without end must not cost more memory than there is.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::{Duration, Instant};

use cases::identity::{become_user, become_user_with, expect, must};
use cases::namespaces::{map_to_root, unshare, CLONE_NEWUSER};
use cases::raw::{call, Sys, ENOMEM};
use cases::supervise::until;
use cases::sys;
use cases::uring::{
    enter, register, register_on, setup, sq, sqe, Op, Params, Resources, Ring, Sqe, Time, Update,
    Vector,
};

const PR_SET_DUMPABLE: u64 = 4;
const CAP_SETUID: u64 = 7;
const EBUSY: i32 = 16;
const EOVERFLOW: i32 = 75;

/// The most results that a program in these tests leaves untaken.
const MANY: u64 = 700_000;

/// What `/proc/meminfo` says of `name`, in MiB.
fn memory(name: &str) -> u64 {
    let info = must(fs::read_to_string("/proc/meminfo"), "meminfo");
    let line = info.lines().find(|line| line.starts_with(name));
    let words = line.and_then(|line| line.split_whitespace().nth(1));
    let kibibytes: u64 = must(words.unwrap_or_default().parse(), name);
    kibibytes / 1024
}

/// Free memory, in MiB.
fn free() -> u64 {
    memory("MemFree:")
}

/// Runs `body` in a process of its own, which the kernel may end for the
/// memory it takes, and waits until the memory is back.
fn alone(what: &str, body: fn()) {
    let before = free();
    let child = sys::spawn(|| {
        must(fs::write("/proc/self/oom_score_adj", "1000"), "offer to go");
        body();
        0
    });
    let status = sys::wait(child);
    let is_over = matches!(status, 0 | 9);
    expect(is_over, true, &format!("{what}: status {status:#x}"));
    let start = Instant::now();
    while free() + 32 < before {
        if start.elapsed() > Duration::from_secs(5) {
            cases::fail(format!("{what}: {before} MiB were free, {} are", free()));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // What the last one took may take a moment to be free for others.
    while Ring::create(8, Params::default()).is_err() {
        if start.elapsed() > Duration::from_secs(5) {
            cases::fail(format!("{what}: no ring can be made any more"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

/// Submits `sqe` again and again until it was `most` times or a result came.
fn repeat(ring: &Ring, sqe: Sqe, most: u64) {
    let mut count = 0;
    while count < most && ring.ready() == 0 {
        let batch = ring.params.sq_entries;
        (0..batch).for_each(|_| ring.push(sqe));
        count += u64::from(must(ring.submit(), "submit"));
    }
    if let Some(cqe) = ring.peek() {
        let refused = [-ENOMEM, -EOVERFLOW];
        expect(refused.contains(&cqe.res), true, &format!("{cqe:?}"));
    }
}

/// Results that nobody takes.
fn results() {
    let ring = Ring::new(32768);
    let mut count = 0;
    while count < MANY {
        (ring.unsubmitted()..32768).for_each(|_| ring.push(Sqe::nop(1)));
        match ring.submit() {
            Ok(submitted) => count += u64::from(submitted),
            Err(error) => return expect(error, EBUSY, "too many results"),
        }
    }
}

/// Messages that nobody takes, from a ring and from no ring.
fn messages() {
    let target = Ring::new(1);
    let message = Sqe::new(Op::MSG_RING, 1).on(&target).off(7);
    for _ in 0..MANY {
        let sent = register_on(-1, register::SEND_MSG_RING, &raw const message as u64, 1);
        if let Err(error) = sent {
            let refused = [ENOMEM, EOVERFLOW];
            expect(refused.contains(&error), true, "too many messages");
            break;
        }
    }
    let quiet = message.with(sqe::CQE_SKIP_SUCCESS);
    repeat(&Ring::new(4096), quiet, MANY);
}

/// Tags of files that were replaced, which nobody takes.
fn tags() {
    let ring = Ring::new(1);
    let file = must(File::open("/dev/null"), "open");
    let (fds, tags) = ([file.as_raw_fd()], [9u64]);
    let files = Resources {
        nr: 1,
        data: fds.as_ptr() as u64,
        tags: tags.as_ptr() as u64,
        ..Resources::default()
    };
    let size = size_of::<Resources>() as u32;
    must(
        ring.register(register::FILES2, &raw const files as u64, size),
        "register a file",
    );
    let update = Update {
        nr: 1,
        data: fds.as_ptr() as u64,
        tags: tags.as_ptr() as u64,
        ..Update::default()
    };
    let size = size_of::<Update>() as u32;
    for _ in 0..MANY {
        must(
            ring.register(register::FILES_UPDATE2, &raw const update as u64, size),
            "replace it",
        );
    }
}

/// Requests that wait for others.
fn drained() {
    let (reader, _writer) = pipe();
    let ring = Ring::new(4096);
    let mut buf = [0u8; 8];
    ring.start(&[Sqe::new(Op::READ, 1).on(&reader).into(&mut buf)]);
    repeat(&ring, Sqe::nop(2).with(sqe::IO_DRAIN), 400_000);
}

/// Requests that wait with much to remember: 16 KiB of vectors each.
fn vectors() {
    let (reader, _writer) = pipe();
    let ring = Ring::new(1024);
    let buf = [0u8; 8];
    let vectors = vec![Vector::of(&buf); 1024];
    let at = vectors.as_ptr() as u64;
    let read = Sqe::new(Op::READV, 1).on(&reader).at(at, 1024);
    repeat(&ring, read, 40_000);
}

/// `IORING_TIMEOUT_MULTISHOT` and `IORING_TIMEOUT_ETIME_SUCCESS`
const REPEATS: u32 = 1 << 6;
const SUCCEEDS: u32 = 1 << 5;

/// Makes and closes rings of some MiB each whose timeouts `leave` has run out
/// but the thread has not looked at, as it must first ask for that.
fn closed(leave: fn(&Ring)) {
    let flags = setup::SINGLE_ISSUER | setup::DEFER_TASKRUN | setup::TASKRUN_FLAG;
    for _ in 0..32 {
        let ring = Ring::with(32768, flags);
        leave(&ring);
    }
}

/// The timer may be past due before its callback queues the work.
/// Observe the flag without entering the ring and running that work.
fn wait_for_timeout(ring: &Ring) {
    until("the timeout left work for the issuer", || {
        ring.flags() & sq::TASKRUN != 0
    });
}

/// One that repeats, and is about to as its ring is closed.
fn repeating() {
    closed(|ring| {
        let time = Time::millis(1);
        ring.start(&[Sqe::new(Op::TIMEOUT, 1)
            .at(time.address(), 1)
            .op_flags(REPEATS)]);
        wait_for_timeout(ring);
    });
}

/// One that waits for a result or an hour, and finds the result that it was
/// called for made up for by a timeout, which counts as one less.
fn counting() {
    closed(|ring| {
        let (short, long) = (Time::millis(1), Time::millis(3_600_000));
        let silent = Sqe::new(Op::TIMEOUT, 1)
            .at(short.address(), 1)
            .op_flags(SUCCEEDS)
            .with(sqe::CQE_SKIP_SUCCESS);
        ring.start(&[
            silent,
            Sqe::new(Op::TIMEOUT, 2).at(long.address(), 1).off(1),
        ]);
        wait_for_timeout(ring);
        ring.start(&[Sqe::nop(3)]);
        let _ = ring.enter(0, 0, enter::GETEVENTS);
    });
}

/// The most that a ring takes when it is made, in MiB: 32,768 entries of 128
/// bytes, and 65,536 results of 32.
const LARGEST: u64 = 6;

fn large(entries: u32) -> Result<Ring, i32> {
    Ring::create(entries, Params::flags(setup::SQE128 | setup::CQE32))
}

/// Has user `uid` make rings until an eighth of the memory is theirs, or they
/// get no more, as root of a user namespace of their own if `is_mapped`.
/// Returns who has them until something is written to the file.
fn hoard(uid: u32, is_mapped: bool) -> (sys::Pid, File) {
    let count = memory("MemTotal:") / 8 / LARGEST + 2;
    let (waits, ends) = pipe();
    let (mut begun, mut begins) = pipe();
    let child = sys::spawn(|| {
        become_user(uid, uid, &[]);
        if is_mapped {
            // Its files in /proc are root's since it changed its user.
            must(call(Sys::prctl, [PR_SET_DUMPABLE, 1, 0, 0, 0]), "prctl");
            must(unshare(CLONE_NEWUSER), "unshare");
            map_to_root(uid, uid);
        }
        let mut rings: Vec<_> = (0..count).map_while(|_| large(32_768).ok()).collect();
        // Smaller ones take what is left.
        for entries in (0..15).rev().map(|shift| 1 << shift) {
            rings.extend(large(entries));
            rings.extend(large(entries));
        }
        must(begins.write_all(b"x"), "say so");
        let _ = (&waits).read(&mut [0; 1]);
        drop(rings);
        0
    });
    drop((waits, begins));
    must(begun.read_exact(&mut [0; 1]), "wait for the rings");
    (child, ends)
}

/// A ring of user `uid` with a request that has to wait.
fn works(uid: u32) {
    let child = sys::spawn(|| {
        become_user(uid, uid, &[]);
        let ring = Ring::new(8);
        let (reader, mut writer) = pipe();
        let mut buf = [0; 8];
        ring.start(&[Sqe::new(Op::READ, 1).on(&reader).into(&mut buf)]);
        must(writer.write_all(b"text"), "write");
        expect(ring.wait().res, 4, "a read that waited");
        0
    });
    let status = sys::wait(child);
    expect(status, 0, &format!("a ring of user {uid}"));
}

/// Users who take all they get leave some for another, and for root. Being
/// root of a user namespace gives a user no more.
fn users() {
    for is_mapped in [false, true] {
        let first = hoard(1000, is_mapped);
        works(1001);
        let second = hoard(1001, is_mapped);
        works(0);
        for (child, mut ends) in [first, second] {
            must(ends.write_all(b"x"), "let go of the rings");
            expect(sys::wait(child), 0, "who has the rings");
        }
    }
}

/// What a ring takes counts for who made it, and is free again once it is
/// gone, also if its last holder is another user by then.
fn passed_on() {
    let own = memory("MemTotal:") / 16 / LARGEST;
    // Together these would be four times what one user may have.
    for _ in 0..8 {
        let child = sys::spawn(|| {
            become_user_with(1000, 1000, &[], 1 << CAP_SETUID);
            let rings: Vec<_> = (0..own / 2)
                .map(|_| must(large(32_768), "a ring"))
                .collect();
            must(call(Sys::setresuid, [1001; 3]), "setresuid");
            drop(rings);
            0
        });
        expect(sys::wait(child), 0, "rings made as another user");
    }
    works(1000);
    works(1001);
}

fn main() {
    users();
    passed_on();
    alone("results", results);
    alone("messages", messages);
    alone("tags", tags);
    alone("drained", drained);
    alone("vectors", vectors);
    alone("repeating timeouts", repeating);
    alone("counting timeouts", counting);
}
