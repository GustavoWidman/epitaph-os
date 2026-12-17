//! File leases exclude other opens until the holder responds to a signal
//! or the kernel breaks the lease.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, isolated, must};
use cases::raw::{at, call, text, Sys, CWD, EACCES, EAGAIN, EBADF, EINTR, EINVAL};
use cases::{fail, signals, sys};

const PATH: &str = "/tmp/file-leases";
const LINK: &str = "/tmp/file-leases-link";
const TIME: &str = "/proc/sys/fs/lease-break-time";
const ENABLE: &str = "/proc/sys/fs/leases-enable";
const F_SETLEASE: u64 = 1024;
const F_GETLEASE: u64 = 1025;
const F_SETSIG: u64 = 10;
const F_SETOWN: u64 = 8;
const F_GETOWN: u64 = 9;
const F_GETSIG: u64 = 11;
const READ: u64 = 0;
const WRITE: u64 = 1;
const UNLOCK: u64 = 2;
const SIGIO: i32 = 29;
const O_NONBLOCK: i32 = 0o4000;
const O_PATH: u64 = 0o10000000;

fn fcntl(file: &File, command: u64, arg: u64) -> Result<u64, i32> {
    call(Sys::fcntl, [file.as_raw_fd() as u64, command, arg])
}

fn set(file: &File, kind: u64) {
    expect(fcntl(file, F_SETLEASE, kind), Ok(0), "set lease");
}

fn check(file: &File, kind: u64) {
    expect(fcntl(file, F_GETLEASE, 0), Ok(kind), "get lease");
}

fn reader() -> File {
    must(File::open(PATH), "open for reading")
}

fn writer() -> File {
    must(
        OpenOptions::new().write(true).open(PATH),
        "open for writing",
    )
}

fn nonblocking(write: bool) -> Result<(), i32> {
    OpenOptions::new()
        .read(!write)
        .write(write)
        .custom_flags(O_NONBLOCK)
        .open(LINK)
        .map(drop)
        .map_err(|err| err.raw_os_error().unwrap())
}

fn grants() {
    let file = reader();
    check(&file, UNLOCK);
    expect(fcntl(&file, F_SETLEASE, UNLOCK), Err(EAGAIN), "no lease");
    expect(fcntl(&file, F_SETLEASE, 7), Err(EINVAL), "unknown type");
    let dir = must(File::open("/tmp"), "directory");
    expect(
        fcntl(&dir, F_SETLEASE, READ),
        Err(EINVAL),
        "directory lease",
    );
    let path = must(
        call(Sys::openat, [CWD, at(&text(PATH)), O_PATH, 0]),
        "O_PATH",
    );
    expect(
        call(Sys::fcntl, [path, F_SETLEASE, READ]),
        Err(EBADF),
        "path lease",
    );
    must(call(Sys::close, [path]), "close O_PATH");
    isolated(|| {
        must(call(Sys::setuid, [1000]), "drop privileges");
        expect(fcntl(&file, F_SETLEASE, READ), Err(EACCES), "not the owner");
    });

    // CAP_LEASE suffices for a file owned by another user.
    let chown = |uid| call(Sys::fchown, [file.as_raw_fd() as u64, uid, u32::MAX.into()]);
    must(chown(1000), "give file away");
    set(&file, WRITE);
    set(&file, UNLOCK);
    must(chown(0), "take file back");

    let other = writer();
    expect(fcntl(&other, F_SETLEASE, READ), Err(EAGAIN), "writable fd");
    expect(
        fcntl(&file, F_SETLEASE, READ),
        Err(EAGAIN),
        "writer present",
    );
    expect(
        fcntl(&other, F_SETLEASE, WRITE),
        Err(EAGAIN),
        "reader present",
    );
    drop(other);
    let other = reader();
    set(&file, READ);
    check(&other, UNLOCK);
    set(&other, READ);
    expect(fcntl(&file, F_SETLEASE, WRITE), Err(EAGAIN), "two readers");
    check(&file, READ);
    drop(other);
    set(&file, WRITE);
    check(&file, WRITE);
    set(&file, READ);
    check(&file, READ);
    drop(file);

    let file = writer();
    let copy = must(file.try_clone(), "dup");
    set(&file, WRITE);
    drop(file);
    check(&copy, WRITE);
    drop(copy);
    expect(nonblocking(true), Ok(()), "last close releases the lease");
}

/// The row for this file, including the device, inode and whole-file range.
fn listed(file: &File, state: &str, kind: &str) {
    let stat = must(file.metadata(), "stat");
    let dev = stat.dev();
    let major = (dev >> 8) & 0xfff;
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffffff00);
    let pid = std::process::id();
    let ino = stat.ino();
    let row = format!("LEASE {state} {kind} {pid} {major:02x}:{minor:02x}:{ino} 0 EOF");
    let table = must(fs::read_to_string("/proc/locks"), "locks");
    if !table
        .lines()
        .any(|line| line.split_whitespace().skip(1).eq(row.split_whitespace()))
    {
        fail(format!("missing {row} in {table}"));
    }
}

fn blocked(child: i32, kind: &str) {
    thread::sleep(Duration::from_millis(40));
    expect(
        call(Sys::wait4, [child as u64, 0, sys::WNOHANG as u64, 0]),
        Ok(0),
        "breaker still waiting",
    );
    let row = format!("-> LEASE BREAKER {kind} {child} <none>:0 0 EOF");
    let table = must(fs::read_to_string("/proc/locks"), "locks with waiter");
    if !table
        .lines()
        .any(|line| line.split_whitespace().skip(1).eq(row.split_whitespace()))
    {
        fail(format!("missing {row} in {table}"));
    }
}

fn open_breaks_write() {
    let file = writer();
    set(&file, WRITE);
    listed(&file, "ACTIVE", "WRITE");
    let child = sys::spawn(|| {
        drop(reader());
        0
    });
    expect(signals::take(SIGIO).code, 128, "default signal");
    check(&file, READ);
    listed(&file, "BREAKING", "READ");
    blocked(child, "READ");
    expect(
        fcntl(&file, F_SETLEASE, WRITE),
        Err(EAGAIN),
        "renew during break",
    );
    set(&file, UNLOCK);
    expect(sys::wait(child), 0, "reader after unlock");
}

fn nonblocking_breaks() {
    let file = reader();
    must(fcntl(&file, F_SETSIG, sys::SIGUSR1 as u64), "choose signal");
    set(&file, WRITE);
    expect(nonblocking(false), Err(EAGAIN), "nonblocking reader");
    let info = signals::take(sys::SIGUSR1);
    expect(
        (info.code, info.first, info.value),
        (3, 0x441, file.as_raw_fd() as u64),
        "POLL_MSG",
    );
    check(&file, READ);
    set(&file, READ);
    expect(nonblocking(false), Ok(()), "reader after downgrade");
    let second = reader();
    // SETLEASE in a child preserves the owner the parent chose. Both
    // descriptions must be notified, even after the child has exited.
    must(
        fcntl(&second, F_SETOWN, std::process::id().into()),
        "set owner",
    );
    isolated(|| set(&second, READ));
    expect(nonblocking(true), Err(EAGAIN), "nonblocking writer");
    signals::take(sys::SIGUSR1);
    signals::take(SIGIO);
    check(&file, UNLOCK);
    check(&second, UNLOCK);
    listed(&file, "BREAKING", "UNLCK");
    set(&file, UNLOCK);
    expect(fcntl(&file, F_GETOWN, 0), Ok(0), "owner after unlock");
    expect(fcntl(&file, F_GETSIG, 0), Ok(0), "signal after unlock");
    expect(nonblocking(true), Err(EAGAIN), "one lease left");
    expect(signals::pending(SIGIO), false, "no second notification");
    drop(second);
    expect(nonblocking(true), Ok(()), "both leases released");
}

fn truncate_breaks_read() {
    let file = reader();
    set(&file, READ);
    let child = sys::spawn(|| {
        must(call(Sys::truncate, [at(&text(LINK)), 0]), "truncate");
        0
    });
    signals::take(SIGIO);
    check(&file, UNLOCK);
    blocked(child, "WRITE");
    expect(file.metadata().unwrap().len(), 4, "size before unlock");
    set(&file, UNLOCK);
    expect(sys::wait(child), 0, "truncate after unlock");
    expect(file.metadata().unwrap().len(), 0, "size after unlock");
}

fn interrupted() {
    let file = reader();
    set(&file, READ);
    isolated(|| {
        signals::interrupt_after(Duration::from_millis(80));
        expect(
            call(Sys::openat, [CWD, at(&text(PATH)), 1, 0]),
            Err(EINTR),
            "interrupted open",
        );
    });
    signals::take(SIGIO);
    check(&file, UNLOCK);
    set(&file, UNLOCK);
}

/// Keep a successful open alive in the join handle until after the
/// lease attempt. There must never be two successes, even momentarily.
fn racing_opens() {
    let file = reader();
    for kind in [READ, WRITE] {
        for _ in 0..32 {
            let start = Barrier::new(2);
            thread::scope(|scope| {
                let other = scope.spawn(|| {
                    start.wait();
                    OpenOptions::new()
                        .write(kind == READ)
                        .read(kind == WRITE)
                        .custom_flags(O_NONBLOCK)
                        .open(LINK)
                });
                start.wait();
                let lease = fcntl(&file, F_SETLEASE, kind);
                let opened = other.join().unwrap();
                if let Err(error) = &opened {
                    expect(error.raw_os_error(), Some(EAGAIN), "racing open");
                }
                match lease {
                    Ok(_) => {
                        expect(opened.is_ok(), false, "conflicting open alongside a lease");
                        set(&file, UNLOCK);
                        signals::take(SIGIO);
                    }
                    Err(error) => expect(error, EAGAIN, "racing lease"),
                }
            });
        }
    }
}

fn limits() {
    let file = reader();
    let enabled = must(fs::read_to_string(ENABLE), "read leases-enable");
    must(fs::write(ENABLE, "0"), "disable leases");
    let result = fcntl(&file, F_SETLEASE, READ);
    must(fs::write(ENABLE, enabled), "restore leases-enable");
    expect(result, Err(EINVAL), "leases disabled");

    let time = must(fs::read_to_string(TIME), "read break time");
    expect(time.trim(), "45", "default break time");
    must(fs::write(TIME, "1"), "shorten break time");
    set(&file, READ);
    let start = Instant::now();
    let other = writer();
    signals::take(SIGIO);
    let elapsed = start.elapsed();
    if !(Duration::from_millis(900)..Duration::from_secs(6)).contains(&elapsed) {
        fail(format!("break took {elapsed:?}"));
    }
    check(&file, UNLOCK);
    expect(
        fcntl(&file, F_SETLEASE, UNLOCK),
        Err(EAGAIN),
        "expired lease has gone",
    );
    drop(other);
    set(&file, WRITE);
    expect(nonblocking(false), Err(EAGAIN), "start downgrade");
    signals::take(SIGIO);
    thread::sleep(Duration::from_millis(1150));
    must(fs::write(TIME, time), "restore break time");
    check(&file, READ);
    expect(nonblocking(false), Ok(()), "forced downgrade");
    set(&file, UNLOCK);
}

fn main() {
    signals::block(&[SIGIO, sys::SIGUSR1]);
    must(fs::write(PATH, "data"), "create");
    must(fs::hard_link(PATH, LINK), "link");
    grants();
    open_breaks_write();
    nonblocking_breaks();
    truncate_breaks_read();
    interrupted();
    racing_opens();
    limits();
    must(fs::remove_file(LINK), "unlink");
    must(fs::remove_file(PATH), "remove");
}
