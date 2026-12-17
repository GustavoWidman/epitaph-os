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
use cases::{fail, namespaces, signals, sys};

const PATH: &str = "/tmp/file-leases";
const LINK: &str = "/tmp/file-leases-link";
const TIME: &str = "/proc/sys/fs/lease-break-time";
const ENABLE: &str = "/proc/sys/fs/leases-enable";
const F_GETFL: u64 = 3;
const O_ASYNC: u64 = 0o20000;
const O_TRUNC: u64 = 0o1000;
const RT: i32 = 40;
const PATIENCE: Duration = Duration::from_secs(15);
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
    let null = must(File::open("/dev/null"), "device");
    expect(fcntl(&null, F_SETLEASE, READ), Err(EINVAL), "device owner");
    isolated(|| {
        let (pipe, _) = sys::pipe_pair();
        must(call(Sys::setuid, [1000]), "drop privileges");
        expect(fcntl(&file, F_SETLEASE, READ), Err(EACCES), "not the owner");
        expect(
            fcntl(&dir, F_SETLEASE, READ),
            Err(EINVAL),
            "directory before owner",
        );
        expect(
            fcntl(&null, F_SETLEASE, READ),
            Err(EACCES),
            "owner before device",
        );
        expect(
            call(Sys::fcntl, [pipe as u64, F_SETLEASE, READ]),
            Err(EACCES),
            "owner before pipe",
        );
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
    if !listed_row(&row) {
        fail(format!("missing {row} in /proc/locks"));
    }
}

fn listed_row(row: &str) -> bool {
    must(fs::read_to_string("/proc/locks"), "locks")
        .lines()
        .any(|line| line.split_whitespace().skip(1).eq(row.split_whitespace()))
}

fn eventually(mut condition: impl FnMut() -> bool, what: &str) {
    let start = Instant::now();
    while !condition() {
        if start.elapsed() >= PATIENCE {
            fail(format!("timed out waiting for {what}"));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn blocked(child: i32, kind: &str) {
    let row = format!("-> LEASE BREAKER {kind} {child} <none>:0 0 EOF");
    eventually(
        || {
            expect(
                call(Sys::wait4, [child as u64, 0, sys::WNOHANG as u64, 0]),
                Ok(0),
                "breaker still waiting",
            );
            listed_row(&row)
        },
        &row,
    );
}

fn open_breaks_write() {
    let file = writer();
    set(&file, WRITE);
    listed(&file, "ACTIVE", "WRITE");
    let open = || {
        sys::spawn(|| {
            check(&file, READ);
            drop(reader());
            0
        })
    };
    let child = sys::spawn(|| {
        check(&file, WRITE);
        drop(reader());
        0
    });
    expect(signals::take(SIGIO).code, 128, "default signal");
    check(&file, READ);
    listed(&file, "BREAKING", "READ");
    blocked(child, "READ");
    let second = open();
    blocked(second, "READ");
    blocked(child, "READ");
    expect(signals::pending(SIGIO), false, "one signal for two waiters");
    expect(
        fcntl(&file, F_SETLEASE, WRITE),
        Err(EAGAIN),
        "renew during break",
    );
    set(&file, UNLOCK);
    expect(sys::wait(child), 0, "reader after unlock");
    expect(sys::wait(second), 0, "second reader after unlock");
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

fn truncating_opens() {
    for (kind, mode, target) in [
        (READ, 0, READ),
        (READ, 1, UNLOCK),
        (WRITE, 0, READ),
        (WRITE, 1, UNLOCK),
    ] {
        must(fs::write(PATH, "data"), "refill");
        let file = reader();
        set(&file, kind);
        let flags = O_TRUNC | O_NONBLOCK as u64 | mode;
        let opened = call(Sys::openat, [CWD, at(&text(PATH)), flags, 0]);
        if kind == READ && mode == 0 {
            let fd = must(opened, "O_RDONLY|O_TRUNC under read lease");
            must(call(Sys::close, [fd]), "close truncating reader");
            expect(file.metadata().unwrap().len(), 0, "read-only truncation");
            expect(signals::pending(SIGIO), false, "no break between readers");
        } else {
            expect(opened, Err(EAGAIN), "conflicting O_TRUNC");
            signals::take(SIGIO);
            expect(
                file.metadata().unwrap().len(),
                4,
                "failed open leaves contents",
            );
        }
        check(&file, target);
        set(&file, UNLOCK);
    }
    let file = writer();
    set(&file, WRITE);
    must(file.set_len(2), "ftruncate by holder");
    check(&file, WRITE);
    expect(
        signals::pending(SIGIO),
        false,
        "ftruncate through same description",
    );
}

fn reopen() {
    let file = reader();
    set(&file, WRITE);
    let path = namespaces::open_path(PATH);
    must(call(Sys::close, [path]), "close naming descriptor");
    check(&file, WRITE);
    expect(signals::pending(SIGIO), false, "O_PATH leaves lease alone");
    let name = text(&format!("/proc/self/fd/{}", file.as_raw_fd()));
    expect(
        call(Sys::openat, [CWD, at(&name), O_NONBLOCK as u64, 0]),
        Err(EAGAIN),
        "reopen through proc",
    );
    signals::take(SIGIO);
    check(&file, READ);
}

fn holder_dies() {
    let (parent, child) = namespaces::turns();
    let holder = sys::spawn(|| {
        let file = reader();
        set(&file, WRITE);
        child.give();
        signals::take(SIGIO);
        child.pass();
        1
    });
    parent.take();
    let opener = sys::spawn(|| {
        drop(writer());
        0
    });
    parent.take();
    blocked(opener, "WRITE");
    must(
        call(Sys::kill, [holder as u64, sys::SIGKILL as u64]),
        "kill holder",
    );
    expect(
        sys::term_signal(sys::wait(holder)),
        Some(sys::SIGKILL),
        "holder killed",
    );
    expect(sys::wait(opener), 0, "death released the lease");
}

fn chosen_signals() {
    for signal in [RT, SIGIO] {
        let file = reader();
        must(fcntl(&file, F_SETSIG, signal as u64), "choose break signal");
        set(&file, WRITE);
        expect(
            nonblocking(false),
            Err(EAGAIN),
            "break with selected signal",
        );
        let info = signals::take(signal);
        expect(
            (info.code, info.first, info.value),
            (3, 0x441, file.as_raw_fd() as u64),
            "selected signal and descriptor",
        );
    }
    isolated(|| {
        must(call(Sys::setpgid, [0, 0]), "own group");
        let file = reader();
        let group = -i64::from(std::process::id());
        must(fcntl(&file, F_SETOWN, group as u64), "choose group");
        set(&file, READ);
        let peer = sys::spawn(|| {
            expect(nonblocking(true), Err(EAGAIN), "break to group");
            signals::take(SIGIO);
            0
        });
        signals::take(SIGIO);
        expect(sys::wait(peer), 0, "both group members heard the signal");
    });
}

fn special_files() {
    namespaces::with_sys(|| {
        let dir = "/tmp/lease-cgroup";
        must(fs::create_dir(dir), "cgroup mount point");
        must(namespaces::mount("none", dir, "cgroup2", 0), "cgroup mount");
        for name in [
            "/proc/locks",
            "/proc/self/status",
            "/proc/self/ns/mnt",
            "/sys/devices/system/cpu/online",
            "/tmp/lease-cgroup/cgroup.procs",
        ] {
            let file = must(File::open(name), name);
            for kind in [READ, WRITE, UNLOCK] {
                expect(fcntl(&file, F_SETLEASE, kind), Err(EINVAL), name);
            }
        }
        must(namespaces::umount(dir, 0), "unmount cgroup");
        must(fs::remove_dir(dir), "remove mount point");
        let name = text("file-leases");
        let queue = must(
            call(Sys::mq_open, [at(&name), 0o100, 0o600, 0]),
            "create queue",
        );
        expect(
            call(Sys::fcntl, [queue, F_SETLEASE, READ]),
            Err(EINVAL),
            "mqueue",
        );
        must(call(Sys::close, [queue]), "close queue");
        must(call(Sys::mq_unlink, [at(&name)]), "unlink queue");
    });
}

const COPY_CHANGES: [&str; 9] = [
    "chmod", "fchmod", "chown", "times", "xattr", "rename", "link", "truncate", "open",
];

/// A lease follows the overlay file, even when metadata alone causes
/// a copy-up. Truncation by name breaks a lease on the overlay itself,
/// but never one held directly on the unchanged lower file.
fn copied(layers: &cases::overlays::Layers) {
    for peer in [false, true] {
        for op in COPY_CHANGES {
            let name = format!("{op}-{peer}");
            let path = layers.at(&format!("merged/{name}"));
            let lower = layers.at(&format!("low1/{name}"));
            let other = format!("{path}-new");
            let leased = if op == "truncate" { &lower } else { &path };
            let file = must(File::open(leased), "lease before copy-up");
            set(&file, READ);
            let change = || {
                let raw = text(&path);
                let p = at(&raw);
                match op {
                    "chmod" => {
                        must(call(Sys::fchmodat, [CWD, p, 0o600]), op);
                    }
                    "fchmod" => {
                        must(call(Sys::fchmod, [file.as_raw_fd() as u64, 0o600]), op);
                    }
                    "chown" => {
                        must(call(Sys::fchownat, [CWD, p, 0, 1, 0]), op);
                    }
                    "times" => {
                        must(call(Sys::utimensat, [CWD, p, 0, 0]), op);
                    }
                    "xattr" => {
                        must(
                            cases::overlays::set_attribute(&path, "user.test", b"ok"),
                            op,
                        );
                    }
                    "rename" => must(fs::rename(&path, &other), op),
                    "link" => must(fs::hard_link(&path, &other), op),
                    "truncate" => {
                        must(call(Sys::truncate, [p, 0]), op);
                    }
                    "open" => {
                        let flags = O_TRUNC | O_NONBLOCK as u64;
                        let fd = must(call(Sys::openat, [CWD, p, flags, 0]), op);
                        must(call(Sys::close, [fd]), "close truncating reader");
                    }
                    _ => unreachable!(),
                }
            };
            if peer {
                isolated(change);
            } else {
                change();
            }
            check(&file, READ);
            expect(signals::pending(SIGIO), false, op);
            expect(must(fs::metadata(&lower), "unchanged lower").len(), 5, op);
            let current = if op == "rename" { &other } else { &path };
            if matches!(op, "open" | "truncate") {
                expect(must(fs::metadata(current), "copied file").len(), 0, op);
            }
            if op != "truncate" {
                let result = call(
                    Sys::openat,
                    [CWD, at(&text(current)), 1 | O_NONBLOCK as u64, 0],
                );
                expect(result, Err(EAGAIN), op);
                signals::take(SIGIO);
                check(&file, UNLOCK);
            }
            set(&file, UNLOCK);
        }
    }

    let path = layers.at("merged/by-name");
    let file = must(File::open(&path), "before truncate");
    set(&file, READ);
    let child = sys::spawn(|| {
        must(
            call(Sys::truncate, [at(&text(&path)), 0]),
            "truncate overlay",
        );
        0
    });
    signals::take(SIGIO);
    blocked(child, "WRITE");
    check(&file, UNLOCK);
    expect(
        fs::metadata(layers.at("upper/by-name")).is_ok(),
        false,
        "no early copy",
    );
    set(&file, UNLOCK);
    expect(sys::wait(child), 0, "truncate after release");
}

/// A metadata change can finish copy-up while a writer waits for the
/// lease. It must neither release the writer nor strand it on the lower.
fn copy_while_waiting(layers: &cases::overlays::Layers) {
    use std::io::Write;

    let path = layers.at("merged/wait");
    let upper = layers.at("upper/wait");
    let file = must(File::open(&path), "lease lower before writer");
    set(&file, READ);
    let writer = sys::spawn(|| {
        let mut opened = must(
            OpenOptions::new().append(true).open(&path),
            "waiting writer",
        );
        must(opened.write_all(b"!"), "append after release");
        0
    });
    signals::take(SIGIO);
    blocked(writer, "WRITE");
    expect(
        fs::metadata(&upper).is_ok(),
        false,
        "writer stopped before copy-up",
    );
    isolated(|| {
        must(
            call(Sys::fchmodat, [CWD, at(&text(&path)), 0o600]),
            "copy while blocked",
        );
    });
    expect(
        must(fs::metadata(&upper), "copy appeared").len(),
        5,
        "no write yet",
    );
    blocked(writer, "WRITE");
    check(&file, UNLOCK);
    set(&file, UNLOCK);
    expect(sys::wait(writer), 0, "writer woke after copy-up");
    expect(
        must(fs::read(&upper), "read result"),
        b"lower!".to_vec(),
        "one append",
    );
    expect(signals::pending(SIGIO), false, "one break");
}

/// sysfs files have no VFS open counts of their own. A lease taken
/// through the overlay must still exclude a second overlay description.
fn uncounted_lower(layers: &cases::overlays::Layers) {
    let lower = layers.at("low1");
    must(
        namespaces::mount("sysfs", &lower, "sysfs", 0),
        "mount sysfs",
    );
    let options = format!("lowerdir={lower}/devices/system/cpu:{}", layers.at("low2"));
    must(
        cases::overlays::mount(&layers.at("merged"), &options),
        "overlay with sysfs lower",
    );
    let path = layers.at("merged/online");
    let file = must(File::open(&path), "overlaid sysfs file");
    set(&file, WRITE);
    check(&file, WRITE);
    expect(
        call(Sys::openat, [CWD, at(&text(&path)), O_NONBLOCK as u64, 0]),
        Err(EAGAIN),
        "break through overlay",
    );
    signals::take(SIGIO);
    check(&file, READ);
    set(&file, UNLOCK);
    drop(must(File::open(&path), "open after unlock"));
    drop(file);
    layers.unmount();
    must(namespaces::umount(&lower, 0), "unmount sysfs");
}

fn overlay() {
    namespaces::inside(0, || {
        let layers = cases::overlays::Layers::new("/tmp/lease-overlay");
        layers.put("upper/file", "data");
        layers.put("low1/copy", "lower");
        layers.put("low1/wait", "lower");
        layers.put("low1/by-name", "lower");
        layers.put("low1/exclusive", "lower");
        for peer in [false, true] {
            for op in COPY_CHANGES {
                layers.put(&format!("low1/{op}-{peer}"), "lower");
            }
        }
        layers.mount("");
        copied(&layers);
        copy_while_waiting(&layers);
        let read = |name: &str| must(File::open(layers.at(name)), name);
        let write = |name: &str| {
            OpenOptions::new()
                .write(true)
                .custom_flags(O_NONBLOCK)
                .open(layers.at(name))
                .map_err(|error| error.raw_os_error().unwrap())
        };
        let refused = |file: &File, kind| {
            expect(
                fcntl(file, F_SETLEASE, kind),
                Err(EAGAIN),
                "other view open",
            );
        };
        let direct = read("upper/file");
        let other = read("merged/file");
        refused(&direct, WRITE);
        drop(other);
        let other = must(write("merged/file"), "overlay writer");
        refused(&direct, READ);
        refused(&direct, WRITE);
        drop(other);
        set(&direct, READ);
        expect(
            write("merged/file").map(drop),
            Err(EAGAIN),
            "break through overlay",
        );
        signals::take(SIGIO);
        check(&direct, UNLOCK);
        set(&direct, UNLOCK);
        drop(direct);

        let merged = read("merged/file");
        let other = must(write("upper/file"), "direct writer");
        // Linux opens the real inode for the overlay but checks a lease
        // taken through the overlay only against opens on that mount.
        // Epitaph also protects the reverse direction.
        if cases::turns::is_epitaph() {
            refused(&merged, READ);
            refused(&merged, WRITE);
            drop(other);
            set(&merged, WRITE);
            listed(&merged, "ACTIVE", "WRITE");
            expect(
                write("upper/file").map(drop),
                Err(EAGAIN),
                "break through upper",
            );
            signals::take(SIGIO);
            check(&merged, UNLOCK);
            set(&merged, UNLOCK);

            let second = layers.at("second");
            must(fs::create_dir(&second), "second mount point");
            must(fs::create_dir(layers.at("work2")), "second work directory");
            let options = layers.options(",index=off").replace("/work,", "/work2,");
            must(cases::overlays::mount(&second, &options), "share upper");
            let writer = must(write("second/file"), "second overlay writer");
            refused(&merged, READ);
            refused(&merged, WRITE);
            drop(writer);
            set(&merged, READ);
            expect(
                write("second/file").map(drop),
                Err(EAGAIN),
                "break across mounts",
            );
            signals::take(SIGIO);
            set(&merged, UNLOCK);
            must(namespaces::umount(&second, 0), "unmount second overlay");

            // Only the new upper should consult this lease after copy-up.
            let exclusive = read("merged/exclusive");
            set(&exclusive, WRITE);
            must(
                call(Sys::fchmod, [exclusive.as_raw_fd() as u64, 0o600]),
                "copy leased file",
            );
            check(&exclusive, WRITE);
            drop(must(write("low1/exclusive"), "detached lower"));
            expect(signals::pending(SIGIO), false, "no break from lower");
            expect(
                write("upper/exclusive").map(drop),
                Err(EAGAIN),
                "exclusive lease follows copy",
            );
            signals::take(SIGIO);
            set(&exclusive, UNLOCK);

            let before = read("merged/copy");
            drop(must(write("merged/copy"), "copy up"));
            let after = read("upper/copy");
            refused(&after, WRITE);
            drop(before);
            set(&after, WRITE);
            set(&after, UNLOCK);
        } else {
            set(&merged, WRITE);
            drop(other);
            drop(must(
                write("upper/file"),
                "direct open bypasses overlay lease",
            ));
            check(&merged, WRITE);
            set(&merged, UNLOCK);
        }
        drop(merged);
        layers.unmount();
        uncounted_lower(&layers);
        must(fs::remove_dir_all(&layers.0), "remove layers");
    });
}

fn limits() {
    let file = reader();
    let enabled = must(fs::read_to_string(ENABLE), "read leases-enable");
    let time = must(fs::read_to_string(TIME), "read break time");
    expect(time.trim(), "45", "default break time");
    let asynchronous = || must(fcntl(&file, F_GETFL, 0), "flags") & O_ASYNC;
    expect(asynchronous(), 0, "before lease");
    set(&file, READ);
    expect(asynchronous(), O_ASYNC, "lease sets O_ASYNC");
    must(fs::write(ENABLE, "0"), "disable leases");
    set(&file, WRITE);
    set(&file, READ);
    set(&file, UNLOCK);
    expect(asynchronous(), 0, "unlock clears O_ASYNC");
    expect(
        fcntl(&file, F_SETLEASE, READ),
        Err(EINVAL),
        "leases disabled",
    );
    for path in [ENABLE, TIME] {
        must(fs::write(path, "-1"), "signed control");
        expect(
            must(fs::read_to_string(path), "read back"),
            "-1\n".into(),
            path,
        );
    }
    set(&file, READ);
    set(&file, UNLOCK);
    must(fs::write(ENABLE, enabled), "restore leases-enable");
    must(fs::write(TIME, "0"), "disable expiry");
    set(&file, READ);
    let child = sys::spawn(|| {
        drop(writer());
        0
    });
    signals::take(SIGIO);
    blocked(child, "WRITE");
    expect(asynchronous(), O_ASYNC, "pending unlock still asynchronous");
    set(&file, UNLOCK);
    expect(sys::wait(child), 0, "untimed wait ends on unlock");
    must(fs::write(TIME, "1"), "shorten break time");
    set(&file, READ);
    let start = Instant::now();
    let other = writer();
    signals::take(SIGIO);
    let elapsed = start.elapsed();
    if !(Duration::from_millis(800)..PATIENCE).contains(&elapsed) {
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
    eventually(|| nonblocking(false).is_ok(), "forced downgrade");
    must(fs::write(TIME, time), "restore break time");
    check(&file, READ);
    expect(nonblocking(false), Ok(()), "forced downgrade");
    set(&file, UNLOCK);
}

fn main() {
    signals::block(&[SIGIO, sys::SIGUSR1, RT]);
    must(fs::write(PATH, "data"), "create");
    must(fs::hard_link(PATH, LINK), "link");
    grants();
    open_breaks_write();
    nonblocking_breaks();
    truncate_breaks_read();
    interrupted();
    truncating_opens();
    reopen();
    holder_dies();
    chosen_signals();
    special_files();
    overlay();
    racing_opens();
    limits();
    must(fs::remove_file(LINK), "unlink");
    must(fs::remove_file(PATH), "remove");
}
