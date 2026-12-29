//! Advisory locks: `flock`, the record locks of `fcntl` and those of open
//! file descriptions. Who owns each, what ends it, what it keeps out, how a
//! wait for one ends, that two processes cannot wait for each other, and whom
//! `/proc/locks` names.

use std::ffi::c_int;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::thread;
use std::time::{Duration, Instant};

use cases::ev::{must, must_fail};
use cases::identity::isolated;
use cases::namespaces::{self, inside, CLONE_NEWPID};
use cases::{fail, sys};

const PATH: &str = "/tmp/file-locks";

const LOCK_SH: c_int = 1;
const LOCK_EX: c_int = 2;
const LOCK_NB: c_int = 4;
const LOCK_UN: c_int = 8;
const LOCK_MAND: c_int = 32;

const F_GETLK: c_int = 5;
const F_SETLK: c_int = 6;
const F_SETLKW: c_int = 7;
const F_OFD_GETLK: c_int = 36;
const F_OFD_SETLK: c_int = 37;
const F_OFD_SETLKW: c_int = 38;

const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;

const SEEK_SET: i16 = 0;
const SEEK_CUR: i16 = 1;
const SEEK_END: i16 = 2;

const EBADF: i32 = 9;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;
const EDEADLK: i32 = 35;

/// How long a wait is watched before it counts as one.
const BLOCKED: Duration = Duration::from_millis(50);

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flock {
    kind: i16,
    whence: i16,
    start: i64,
    len: i64,
    pid: c_int,
}

extern "C" {
    #[link_name = "flock"]
    fn c_flock(fd: c_int, operation: c_int) -> c_int;
    fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
}

fn open() -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(PATH)
        .unwrap_or_else(|err| fail(format!("open {PATH}: {err}")))
}

fn flock(file: &impl AsRawFd, operation: c_int) -> isize {
    // SAFETY: plain libc call.
    unsafe { c_flock(file.as_raw_fd(), operation) as isize }
}

fn bytes(kind: i16, start: i64, len: i64) -> Flock {
    Flock {
        kind,
        whence: SEEK_SET,
        start,
        len,
        pid: 0,
    }
}

fn record(file: &impl AsRawFd, command: c_int, mut lock: Flock) -> isize {
    // SAFETY: `lock` is a `struct flock` that outlives the call.
    unsafe { fcntl(file.as_raw_fd(), command, &raw mut lock) as isize }
}

/// What `F_GETLK` or `F_OFD_GETLK` says is in the way of `lock`.
fn in_the_way(file: &impl AsRawFd, command: c_int, mut lock: Flock) -> Flock {
    // SAFETY: as above.
    let ret = unsafe { fcntl(file.as_raw_fd(), command, &raw mut lock) };
    must(ret as isize, "F_GETLK");
    lock
}

/// Runs `child` in a process of its own and returns its exit status.
fn in_child(child: impl FnOnce() -> c_int) -> c_int {
    let status = sys::wait(sys::spawn(child));
    sys::exit_code(status).unwrap_or_else(|| fail(format!("the child ended with {status:#x}")))
}

/// Whether another process could take `lock` on the file now.
fn another_may(lock: Flock) -> bool {
    in_child(|| {
        let file = open();
        c_int::from(record(&file, F_SETLK, lock) == 0)
    }) == 1
}

fn expect(holds: bool, what: &str) {
    if !holds {
        fail(what);
    }
}

fn flock_belongs_to_the_description() {
    let (first, second) = (open(), open());
    must(flock(&first, LOCK_EX), "LOCK_EX");
    must(flock(&first, LOCK_EX), "LOCK_EX again");
    must_fail(
        flock(&second, LOCK_EX | LOCK_NB),
        EAGAIN,
        "a second LOCK_EX",
    );
    must_fail(
        flock(&second, LOCK_SH | LOCK_NB),
        EAGAIN,
        "LOCK_SH over LOCK_EX",
    );

    // A duplicate is the same description, and so is a child's.
    let duplicate = first.try_clone().expect("dup");
    must(
        flock(&duplicate, LOCK_EX | LOCK_NB),
        "LOCK_EX of a duplicate",
    );
    expect(
        in_child(|| c_int::from(flock(&first, LOCK_EX | LOCK_NB) == 0)) == 1,
        "a child does not share its parent's flock",
    );
    drop(first);
    must_fail(
        flock(&second, LOCK_SH | LOCK_NB),
        EAGAIN,
        "after one of two closes",
    );
    drop(duplicate);
    must(
        flock(&second, LOCK_SH | LOCK_NB),
        "LOCK_SH after the last close",
    );

    // Two share it, and neither gets it alone. The failed conversion loses
    // what it had.
    let third = open();
    must(flock(&third, LOCK_SH | LOCK_NB), "a second LOCK_SH");
    must_fail(flock(&third, LOCK_EX | LOCK_NB), EAGAIN, "an upgrade");
    must(
        flock(&second, LOCK_EX | LOCK_NB),
        "an upgrade by the last holder",
    );
    must(flock(&second, LOCK_UN), "LOCK_UN");
    must(flock(&second, LOCK_UN), "LOCK_UN of nothing");
    must(flock(&third, LOCK_EX | LOCK_NB), "LOCK_EX after LOCK_UN");
    must_fail(
        flock(&third, LOCK_SH | LOCK_EX),
        EINVAL,
        "two kinds at once",
    );
    must(flock(&second, LOCK_MAND | LOCK_EX), "LOCK_MAND");
    must(
        flock(&third, LOCK_EX | LOCK_NB),
        "LOCK_EX beside LOCK_MAND, which nobody has",
    );

    // Record locks do not see it, and any file can have one.
    must(
        record(&second, F_SETLK, bytes(F_WRLCK, 0, 0)),
        "F_SETLK beside a flock",
    );
    let dir = File::open("/tmp").expect("open /tmp");
    must(flock(&dir, LOCK_EX | LOCK_NB), "flock of a directory");
    let (reader, writer) = sys::pipe_pair();
    must(flock(&reader, LOCK_EX | LOCK_NB), "flock of a pipe");
    // SAFETY: closes descriptors this function owns.
    unsafe { (sys::close(reader), sys::close(writer)) };
}

fn flock_waits() {
    let held = open();
    must(flock(&held, LOCK_EX), "LOCK_EX");
    let start = Instant::now();
    let child = sys::spawn(|| {
        let file = open();
        must(flock(&file, LOCK_EX), "a LOCK_EX that waits");
        c_int::from(start.elapsed() < BLOCKED)
    });
    thread::sleep(BLOCKED);
    must(flock(&held, LOCK_UN), "LOCK_UN");
    expect(
        sys::exit_code(sys::wait(child)) == Some(0),
        "LOCK_EX did not wait for the holder",
    );
}

fn records_belong_to_the_process() {
    let file = open();
    must(record(&file, F_SETLK, bytes(F_WRLCK, 100, 100)), "F_SETLK");
    // SAFETY: plain libc call.
    let me = unsafe { sys::getpid() };

    // The same process may change it through any descriptor, and no other
    // may take a byte of it.
    let other = open();
    must(
        record(&other, F_SETLK, bytes(F_WRLCK, 150, 10)),
        "the owner again",
    );
    expect(
        another_may(bytes(F_WRLCK, 0, 100)),
        "a lock before it is refused",
    );
    expect(
        another_may(bytes(F_WRLCK, 200, 0)),
        "a lock after it is refused",
    );
    expect(
        !another_may(bytes(F_RDLCK, 199, 1)),
        "its last byte is free",
    );
    in_child(|| {
        let mine = open();
        let found = in_the_way(&mine, F_GETLK, bytes(F_WRLCK, 0, 0));
        let expected = Flock {
            pid: me,
            ..bytes(F_WRLCK, 100, 100)
        };
        expect(found == expected, &format!("F_GETLK found {found:?}"));
        let free = in_the_way(&mine, F_GETLK, bytes(F_WRLCK, 0, 100));
        expect(
            free.kind == F_UNLCK,
            &format!("F_GETLK of free bytes: {free:?}"),
        );
        0
    });

    // A hole splits it, and a weaker kind lets readers in.
    must(record(&file, F_SETLK, bytes(F_UNLCK, 120, 10)), "F_UNLCK");
    expect(another_may(bytes(F_WRLCK, 120, 10)), "the hole is locked");
    expect(
        !another_may(bytes(F_WRLCK, 119, 1)),
        "the bytes before the hole are free",
    );
    expect(
        !another_may(bytes(F_WRLCK, 130, 1)),
        "the bytes after the hole are free",
    );
    must(
        record(&file, F_SETLK, bytes(F_RDLCK, 100, 20)),
        "F_RDLCK over F_WRLCK",
    );
    expect(
        another_may(bytes(F_RDLCK, 100, 20)),
        "two readers do not share",
    );
    expect(
        !another_may(bytes(F_WRLCK, 100, 20)),
        "a writer joins a reader",
    );

    // Closing any descriptor of the file ends all of them.
    drop(other);
    expect(
        another_may(bytes(F_WRLCK, 0, 0)),
        "a close leaves the locks",
    );
}

fn records_take_any_range() {
    let mut file = open();
    file.set_len(1000).expect("set the length");
    file.seek(SeekFrom::Start(500)).expect("seek");
    let from = |whence, start, len| Flock {
        whence,
        ..bytes(F_WRLCK, start, len)
    };
    for (lock, first, len) in [
        (from(SEEK_CUR, 10, 5), 510, 5),
        (from(SEEK_CUR, 0, -100), 400, 100),
        (from(SEEK_END, -10, 0), 990, 0),
    ] {
        must(record(&file, F_SETLK, lock), "F_SETLK");
        let found = in_child(|| {
            let found = in_the_way(&open(), F_GETLK, bytes(F_WRLCK, 0, 0));
            c_int::from((found.start, found.len) == (first, len))
        });
        expect(found == 1, &format!("{lock:?} locked other bytes"));
        must(record(&file, F_SETLK, bytes(F_UNLCK, 0, 0)), "F_UNLCK");
    }
    must_fail(
        record(&file, F_SETLK, bytes(F_WRLCK, -1, 1)),
        EINVAL,
        "before the start",
    );
    must_fail(
        record(&file, F_SETLK, bytes(7, 0, 1)),
        EINVAL,
        "an unknown type",
    );
    let reader = File::open(PATH).expect("open to read");
    must_fail(
        record(&reader, F_SETLK, bytes(F_WRLCK, 0, 1)),
        EBADF,
        "a writer's lock to read",
    );
    must(
        record(&reader, F_SETLK, bytes(F_RDLCK, 0, 1)),
        "a reader's lock",
    );
}

fn descriptions_own_records() {
    let (first, second) = (open(), open());
    must(
        record(&first, F_OFD_SETLK, bytes(F_WRLCK, 0, 10)),
        "F_OFD_SETLK",
    );
    must_fail(
        record(&second, F_OFD_SETLK, bytes(F_WRLCK, 5, 10)),
        EAGAIN,
        "another description",
    );
    let found = in_the_way(&second, F_OFD_GETLK, bytes(F_RDLCK, 5, 10));
    let expected = Flock {
        pid: -1,
        ..bytes(F_WRLCK, 0, 10)
    };
    expect(found == expected, &format!("F_OFD_GETLK found {found:?}"));
    // With `F_UNLCK` it finds what the description has itself.
    let own = in_the_way(&first, F_OFD_GETLK, bytes(F_UNLCK, 9, 0));
    expect(
        own == expected,
        &format!("F_OFD_GETLK found {own:?} of its own"),
    );
    for (file, from) in [(&first, 10), (&second, 0)] {
        let none = bytes(F_UNLCK, from, 0);
        let found = in_the_way(file, F_OFD_GETLK, none);
        expect(
            found == none,
            &format!("F_OFD_GETLK found {found:?} as its own"),
        );
    }
    must_fail(
        record(&first, F_GETLK, bytes(F_UNLCK, 0, 0)),
        EINVAL,
        "F_GETLK with F_UNLCK",
    );
    must_fail(
        record(&second, F_SETLK, bytes(F_WRLCK, 5, 10)),
        EAGAIN,
        "the process that opened the description",
    );
    let pid = Flock {
        pid: 1,
        ..bytes(F_WRLCK, 0, 1)
    };
    must_fail(
        record(&first, F_OFD_SETLK, pid),
        EINVAL,
        "F_OFD_SETLK with a pid",
    );

    // Threads are kept apart by it, and the last close ends it.
    let waiter = thread::spawn(move || {
        must(
            record(&second, F_OFD_SETLKW, bytes(F_WRLCK, 0, 0)),
            "F_OFD_SETLKW",
        );
    });
    thread::sleep(BLOCKED);
    expect(!waiter.is_finished(), "F_OFD_SETLKW did not wait");
    drop(first);
    waiter.join().expect("the waiter");
}

extern "C" fn on_signal(_signal: c_int) {}

fn a_signal_ends_a_wait() {
    let file = open();
    must(record(&file, F_SETLK, bytes(F_WRLCK, 0, 0)), "F_SETLK");
    let child = sys::spawn(|| {
        let handler = on_signal as extern "C" fn(c_int) as usize;
        sys::set_handler(sys::SIGUSR1, handler, 0);
        let file = open();
        must_fail(
            record(&file, F_SETLKW, bytes(F_WRLCK, 0, 0)),
            sys::EINTR,
            "an interrupted F_SETLKW",
        );
        0
    });
    // Signals sent before the wait are lost, so they repeat.
    let status = loop {
        thread::sleep(BLOCKED / 5);
        let mut status = 0;
        // SAFETY: plain libc calls; `status` outlives them.
        let ended = unsafe { sys::waitpid(child, &raw mut status, sys::WNOHANG) };
        if ended == child {
            break status;
        }
        if fs::read_to_string(format!("/proc/{child}/stat")).is_ok_and(|stat| stat.contains(") S "))
        {
            // SAFETY: plain libc call.
            unsafe { sys::kill(child, sys::SIGUSR1) };
        }
    };
    expect(
        sys::exit_code(status) == Some(0),
        "a signal did not end F_SETLKW",
    );
}

/// Two processes hold a byte each and want the other's: the second to ask
/// is told, and once it lets go the first gets both.
fn no_deadlocks() {
    let file = open();
    must(
        record(&file, F_SETLK, bytes(F_WRLCK, 0, 1)),
        "the first byte",
    );
    let (ready, tell) = sys::pipe_pair();
    let child = sys::spawn(|| {
        let file = open();
        must(
            record(&file, F_SETLK, bytes(F_WRLCK, 1, 1)),
            "the second byte",
        );
        must(
            sys::write_all(tell, b"!").map_or(-1, |()| 0),
            "tell the parent",
        );
        must(
            record(&file, F_SETLKW, bytes(F_WRLCK, 0, 1)),
            "the wait for the first byte",
        );
        0
    });
    let mut byte = 0u8;
    // SAFETY: `byte` takes the one byte read.
    must(
        unsafe { sys::read(ready, (&raw mut byte).cast(), 1) },
        "read",
    );
    thread::sleep(BLOCKED);
    must_fail(
        record(&file, F_SETLKW, bytes(F_WRLCK, 1, 1)),
        EDEADLK,
        "a wait for a process that waits for this one",
    );
    must(record(&file, F_SETLK, bytes(F_UNLCK, 0, 1)), "F_UNLCK");
    expect(
        sys::exit_code(sys::wait(child)) == Some(0),
        "the child got no lock",
    );
    // The wait is over, so the same request is no deadlock any more.
    must(record(&file, F_SETLKW, bytes(F_WRLCK, 0, 2)), "both bytes");
}

/// Processes that add to a number in a file under a lock lose no addition.
fn locks_exclude() {
    const PROCESSES: usize = 4;
    const ROUNDS: usize = 200;
    let add = |whole: bool| {
        let file = open();
        for _ in 0..ROUNDS {
            match whole {
                true => must(flock(&file, LOCK_EX), "LOCK_EX"),
                false => must(record(&file, F_SETLKW, bytes(F_WRLCK, 0, 1)), "F_SETLKW"),
            };
            // Through the same descriptor: closing another one of the file
            // would end the record lock.
            let mut text = [0u8; 8];
            file.read_exact_at(&mut text, 0).expect("read the number");
            let number: usize = std::str::from_utf8(&text)
                .ok()
                .and_then(|text| text.parse().ok())
                .unwrap_or_else(|| fail("the number is torn"));
            let text = format!("{:08}", number + 1);
            file.write_all_at(text.as_bytes(), 0)
                .expect("write the number");
            match whole {
                true => must(flock(&file, LOCK_UN), "LOCK_UN"),
                false => must(record(&file, F_SETLK, bytes(F_UNLCK, 0, 1)), "F_UNLCK"),
            };
        }
        0
    };
    for whole in [true, false] {
        fs::write(PATH, "00000000").expect("write the file");
        let children: Vec<_> = (0..PROCESSES).map(|_| sys::spawn(|| add(whole))).collect();
        for child in children {
            expect(
                sys::exit_code(sys::wait(child)) == Some(0),
                "an adder failed",
            );
        }
        let total = fs::read_to_string(PATH).expect("read the total");
        let expected = format!("{:08}", PROCESSES * ROUNDS);
        expect(
            total == expected,
            &format!("{total} additions of {expected}"),
        );
    }
}

/// The kind and the process of each lock on `file` that `/proc/locks` lists.
fn listed(file: &File) -> Vec<(String, i32)> {
    let ino = file.metadata().expect("fstat").ino().to_string();
    let text = fs::read_to_string("/proc/locks").expect("/proc/locks");
    let rows = text.lines().filter_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [_, class, _, _, pid, id, ..] = fields[..] else {
            fail(format!("/proc/locks says {line}"));
        };
        let is_of_file = id.rsplit(':').next() == Some(&ino);
        is_of_file.then(|| (class.to_string(), pid.parse().expect("a number")))
    });
    let mut rows: Vec<_> = rows.collect();
    rows.sort();
    rows
}

fn expect_listed(file: &File, want: &[(&str, i32)], what: &str) {
    let got = listed(file);
    let want: Vec<_> = want.iter().map(|&(kind, pid)| (kind.into(), pid)).collect();
    if got != want {
        fail(format!("{what}: /proc/locks has {got:?}, not {want:?}"));
    }
}

/// A child takes a lock on its parent's description, and ends.
fn flock_in_child(file: &File) -> i32 {
    let child = sys::spawn(|| {
        must(flock(file, LOCK_EX), "LOCK_EX in a child");
        0
    });
    expect(sys::exit_code(sys::wait(child)) == Some(0), "the child");
    child
}

/// The list names who took a lock with `flock` even once that process is
/// gone, and nobody for a lock of a description. In another PID namespace it
/// leaves out the locks of those who have no number there.
fn the_list_names_the_taker() {
    let me = std::process::id() as i32;
    let (whole, own, records) = (open(), open(), open());
    let child = flock_in_child(&whole);
    must(
        record(&own, F_OFD_SETLK, bytes(F_WRLCK, 0, 1)),
        "F_OFD_SETLK",
    );
    must(record(&records, F_SETLK, bytes(F_WRLCK, 10, 1)), "F_SETLK");
    let outside = [("FLOCK", child), ("OFDLCK", -1), ("POSIX", me)];
    expect_listed(&whole, &outside, "three locks");
    // Taking it again changes nothing.
    must(flock(&whole, LOCK_EX), "LOCK_EX again");
    expect_listed(&whole, &outside, "the same lock again");

    inside(CLONE_NEWPID, || {
        isolated(|| {
            let mounted = namespaces::mount("proc", "/proc", "proc", 0);
            namespaces::must(mounted, "a mount of proc");
            expect_listed(&whole, &[("OFDLCK", -1)], "another namespace");
            let path = format!("{PATH}-inside");
            let file = File::create(&path).expect("a file");
            must(flock(&file, LOCK_EX), "LOCK_EX inside");
            expect_listed(&file, &[("FLOCK", 1)], "the first process");
            must(flock(&file, LOCK_UN), "LOCK_UN");
            flock_in_child(&file);
            expect_listed(&file, &[], "a process that is gone");
            fs::remove_file(&path).expect("unlink");
        });
    });

    // A conversion takes it anew.
    must(flock(&whole, LOCK_SH), "LOCK_SH");
    let converted = [("FLOCK", me), ("OFDLCK", -1), ("POSIX", me)];
    expect_listed(&whole, &converted, "a conversion");
}

fn main() {
    fs::write(PATH, "").unwrap_or_else(|err| fail(format!("create {PATH}: {err}")));
    flock_belongs_to_the_description();
    flock_waits();
    records_belong_to_the_process();
    records_take_any_range();
    descriptions_own_records();
    a_signal_ends_a_wait();
    no_deadlocks();
    locks_exclude();
    the_list_names_the_taker();
    let _ = fs::remove_file(PATH);
}
