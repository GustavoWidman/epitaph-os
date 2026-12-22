//! Those who wait for a lock on one file: when it is let go, those wake that
//! can have theirs at once, and the next in line if one of them gives up.

use std::ffi::c_int;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::ipc::{catch, expect_success, interrupt, until_asleep, Waiting};
use cases::raw::{call, Sys, EINTR};
use cases::supervise::{put_down, shared, until};
use cases::sys;

const PATH: &str = "/tmp/lock-waiters";
const WAITERS: usize = 8;
const ROUNDS: usize = 300;
/// How long a lock is handed around.
const ROUND: Duration = Duration::from_secs(1);
const EDEADLK: i32 = 35;

const F_SETLKW: u64 = 7;
const F_OFD_SETLKW: u64 = 38;
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;
const LOCK_EX: c_int = 2;
const LOCK_UN: c_int = 8;

/// `struct flock`.
#[repr(C)]
struct Flock {
    kind: i16,
    whence: i16,
    start: i64,
    len: i64,
    pid: i32,
}

extern "C" {
    #[link_name = "flock"]
    fn c_flock(fd: c_int, operation: c_int) -> c_int;
}

fn open() -> File {
    let mut options = File::options();
    let options = options.read(true).write(true).create(true);
    must(options.truncate(false).open(PATH), PATH)
}

/// A record lock of `kind` on `len` bytes from `start` on, once it is free.
fn lock_with(command: u64, file: &File, kind: i16, start: i64, len: i64) -> Result<u64, i32> {
    let lock = Flock {
        kind,
        whence: 0,
        start,
        len,
        pid: 0,
    };
    let args = [file.as_raw_fd() as u64, command, &raw const lock as u64];
    call(Sys::fcntl, args)
}

fn lock(file: &File, kind: i16, start: i64, len: i64) -> Result<u64, i32> {
    lock_with(F_SETLKW, file, kind, start, len)
}

fn flock(file: &File, operation: c_int) -> Result<u64, i32> {
    // SAFETY: plain libc call.
    match unsafe { c_flock(file.as_raw_fd(), operation) } {
        0 => Ok(0),
        _ => Err(sys::errno()),
    }
}

/// A child that sleeps in `wait`, which goes well.
fn waiter(wait: impl FnOnce() -> Result<u64, i32>) -> sys::Pid {
    let pid = sys::spawn(|| {
        expect(wait(), Ok(0), "a lock");
        0
    });
    until_asleep(pid);
    pid
}

/// What does not let anybody in wakes nobody.
fn asleep() {
    let file = open();
    must(lock(&file, F_WRLCK, 0, 1), "a lock");
    let children = (0..WAITERS).map(|_| waiter(|| lock(&file, F_WRLCK, 0, 1)));
    let mut waiting = Waiting::new(children);
    put_down(waiter(|| lock(&file, F_WRLCK, 0, 1)));
    waiting.expect_asleep("the end of the last that waited");
    // Linux wakes the one behind this one, which goes on waiting.
    put_down(waiting.take_first());
    waiting = waiting.again();
    let other = open();
    must(lock_with(F_OFD_SETLKW, &other, F_WRLCK, 5, 1), "a lock");
    waiting.expect_asleep("a lock on other bytes");
    must(lock_with(F_OFD_SETLKW, &other, F_UNLCK, 5, 1), "an unlock");
    waiting.expect_asleep("an unlock of other bytes");
    must(lock(&file, F_UNLCK, 0, 0), "an unlock");
    // Each that ends lets the next in.
    waiting.expect_ends(WAITERS - 1, "a line of writers");
}

/// While one of a line has the lock, those behind it sleep.
fn one_by_one() {
    let file = open();
    must(flock(&file, LOCK_EX), "flock");
    let [holder, turn] = shared::<2>();
    let children = (0..WAITERS).map(|_| {
        waiter(|| {
            let own = open();
            let taken = flock(&own, LOCK_EX);
            let mine = turn.load(Relaxed);
            holder.store(std::process::id().into(), Relaxed);
            while turn.load(Relaxed) == mine {
                std::thread::yield_now();
            }
            taken
        })
    });
    let mut waiting = Waiting::new(children);
    must(flock(&file, LOCK_UN), "flock");
    for _ in 0..WAITERS {
        until("the next with the lock", || holder.load(Relaxed) != 0);
        let next = holder.swap(0, Relaxed) as sys::Pid;
        waiting.take(next);
        waiting.expect_asleep("a lock that one of them got");
        turn.fetch_add(1, Relaxed);
        expect_success(next, "one that had the lock");
    }
}

fn readers() {
    let file = open();
    must(lock(&file, F_WRLCK, 0, 10), "a lock");
    let readers = (0..4).map(|_| waiter(|| lock(&file, F_RDLCK, 0, 10)));
    let mut readers = Waiting::new(readers);
    let mut other = Waiting::new([waiter(|| lock(&file, F_WRLCK, 9, 1))]);
    // Less than it had lets the readers in, and not the writer.
    must(lock(&file, F_RDLCK, 0, 10), "a weaker lock");
    readers.expect_ends(4, "readers");
    must(lock(&file, F_UNLCK, 0, 0), "an unlock");
    other.expect_ends(1, "the writer after them");
}

/// Two that would wait for each other are found, though one of them slept
/// while the lock it waits for went from one to another.
fn deadlock() {
    let file = open();
    must(lock(&file, F_WRLCK, 0, 1), "a lock");
    let [step] = shared::<1>();
    let second = waiter(|| {
        let taken = lock(&file, F_WRLCK, 0, 1);
        step.store(1, Relaxed);
        while step.load(Relaxed) == 1 {
            std::thread::yield_now();
        }
        expect(lock(&file, F_WRLCK, 1, 1), Err(EDEADLK), "a circle");
        taken
    });
    let third = waiter(|| {
        must(lock(&file, F_WRLCK, 1, 1), "a lock");
        lock(&file, F_WRLCK, 0, 1)
    });
    must(lock(&file, F_UNLCK, 0, 1), "an unlock");
    while step.load(Relaxed) == 0 {
        std::thread::yield_now();
    }
    until_asleep(third);
    step.store(2, Relaxed);
    expect_success(second, "the one that found the circle");
    expect_success(third, "the one behind it");
}

/// Those who only hand one lock around never wait in a circle, whoever of them
/// comes first when it is let go.
fn handed_around() {
    let children = [(); 4].map(|()| {
        sys::spawn(|| {
            let file = open();
            let start = Instant::now();
            while start.elapsed() < ROUND {
                must(lock(&file, F_WRLCK, 0, 1), "a lock");
                must(lock(&file, F_UNLCK, 0, 1), "an unlock");
            }
            0
        })
    });
    for child in children {
        expect_success(child, "one of those that hand a lock around");
    }
}

/// A signal ends a wait as the lock is let go, and the next one gets it.
fn signals() {
    catch(sys::SIGUSR1, 0);
    let file = open();
    for round in 0..ROUNDS {
        must(lock(&file, F_WRLCK, 0, 1), "a lock");
        let first = sys::spawn(|| match lock(&file, F_WRLCK, 0, 1) {
            Ok(0) | Err(EINTR) => 0,
            other => other.unwrap_or_else(|err| err as u64) as i32,
        });
        until_asleep(first);
        let second = waiter(|| lock(&file, F_WRLCK, 0, 1));
        let kill = || must(call(Sys::kill, [first as u64, sys::SIGUSR1 as u64]), "kill");
        if round % 2 == 0 {
            kill();
        }
        must(lock(&file, F_UNLCK, 0, 1), "an unlock");
        if round % 2 != 0 {
            kill();
        }
        expect_success(first, "a waiter that a signal met");
        expect_success(second, "the one behind it");
    }
    must(lock(&file, F_WRLCK, 0, 1), "a lock");
    let last = sys::spawn(|| {
        expect(lock(&file, F_WRLCK, 0, 1), Err(EINTR), "a lock");
        0
    });
    interrupt(last, sys::SIGUSR1);
    expect_success(last, "a waiter that a signal ended");
}

fn main() {
    asleep();
    one_by_one();
    readers();
    deadlock();
    handed_around();
    signals();
    let _ = std::fs::remove_file(PATH);
}
