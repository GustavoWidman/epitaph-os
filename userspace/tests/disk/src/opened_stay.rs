//! Has programs go on with their open files under one kernel after another:
//! files on a disk, in memory and of an overlay, with and without a name,
//! directories that are half read, devices, locks and leases, also those that
//! somebody waits for, FIFOs, sockets with a path, requests of `io_submit`, what
//! `inotify` watches, what the kernel writes as somebody reads it, its log,
//! files that are mapped, pseudo-terminals, message queues of `mq_open`, what
//! `shmget`, `semget` and `msgget` made, and what Landlock allows. Each looks
//! itself whether all is as it was. The first process looks whether the kernel
//! says the same of all of them, and starts the next one.

use std::collections::BTreeSet;
use std::ffi::c_int;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::process;

use cases::identity::{expect, must};
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{at, call, text, Sys, CWD, EAGAIN, EBADF, ENOENT, ENOSPC};
use cases::supervise::until;
use cases::sys::{self, Pid};
use cases::unix::{receive_files, send_files};
use disk::next::{self, say, Next};
use disk::stay::{
    self, compare, make, mount, names, unmount, Child, DETACH, NODEV, NOEXEC, NOSUID, RDONLY,
    REMOUNT,
};

mod bound;
mod domains;
mod fifos;
mod logging;
mod mapped;
mod native;
mod ptys;
mod queues;
mod reading;
mod requests;
mod sysv;
mod watching;

use sysv::waits;

// The children are programs of Epitaph's too, whose own calls some make.
epitaph::native!();

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// Has this program do nothing but wait.
const WAIT: &str = "wait";
/// What the root is on, which is ext4 or Cairn.
const DISK: &str = "/dev/vda1";
/// A place on the disk, and one in memory.
const PLACES: [&str; 2] = ["/disk/opened", "/run/opened"];
/// An overlay that shows a directory of the disk and has all changes in memory.
const OVERLAY: &str = "/overlay";
const LAYERS: [&str; 3] = ["/disk/lower", "/run/upper", "/run/work"];

const F_DUPFD_CLOEXEC: u64 = 1030;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;
const F_SETOWN: u64 = 8;
const F_GETOWN: u64 = 9;
const F_SETSIG: u64 = 10;
const F_SETOWN_EX: u64 = 15;
const F_GETOWN_EX: u64 = 16;
const F_GETSIG: u64 = 11;
const F_OFD_GETLK: u64 = 36;
const F_OFD_SETLK: u64 = 37;
const F_SETLEASE: u64 = 1024;
const F_GETLEASE: u64 = 1025;
const F_RDLCK: u64 = 0;
const F_WRLCK: u64 = 1;
const F_UNLCK: u64 = 2;
const LOCK_SH: u64 = 1;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;
const O_NONBLOCK: i32 = 0o4000;
const O_ASYNC: u64 = 0o20000;
const O_PATH: u64 = 0o10_000_000;
const O_TMPFILE: i32 = 0o20_000_000;
/// The directory flag of the architecture, which `O_TMPFILE` needs too.
const O_DIRECTORY: i32 = if cfg!(target_arch = "aarch64") {
    0o40000
} else {
    0o200_000
};
/// A signal of real time, so that none gets lost.
const TOLD: c_int = 41;

fn main() -> ! {
    native::translate();
    if std::env::args().nth(1).as_deref() == Some(WAIT) {
        loop {
            std::thread::park();
        }
    }
    let next = Next::on_disk();
    must(pty::set(0, TIOCSCTTY, 0), "TIOCSCTTY");
    stay::begin();
    signals(&[TOLD]);
    mount_all();
    let children = children();
    for number in 1..=KERNELS {
        next.load(number);
        let before = describe(&children);
        let waiting = waiters();
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        // Each of them asks for its lease again once it runs.
        pty::expect_soon(waiters, waiting, "who waits for a lease");
        compare(&before, &describe(&children));
        children.iter().for_each(Child::look);
        say(&format!("the files are open under kernel {number}"));
    }
    children.into_iter().for_each(Child::end);
    // Those that they had.
    while call(Sys::wait4, [u64::MAX, 0, 0, 0]).is_ok() {}
    expect(locks().is_empty(), true, "a lock is left");
    must(unmount(OVERLAY, 0), OVERLAY);
    for place in PLACES.into_iter().chain([LAYERS[0]]) {
        must(fs::remove_dir_all(place), place);
    }
    // Whoever still used a file there would keep the disk from that.
    must(unmount("/disk", 0), "unmounting the disk");
    must(unmount("/run", DETACH), "unmounting /run");
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("files stayed open under {KERNELS} kernels"));
    loop {
        std::thread::park();
    }
}

fn mount_all() {
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    for directory in ["/run", "/disk", "/sys"] {
        make(directory);
    }
    mount("sysfs", "/sys", "sysfs", bare, "");
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", bare, "");
    mount("run", "/run", "tmpfs", NOSUID | NODEV, "");
    mount(DISK, "/disk", &kind_of_root(), 0, "");
    ptys::mount_first();
    queues::mount_first();
    PLACES.into_iter().for_each(make);
    LAYERS.into_iter().chain([OVERLAY]).for_each(make);
    let [lower, upper, work] = LAYERS;
    let options = format!("lowerdir={lower},upperdir={upper},workdir={work}");
    mount("overlay", OVERLAY, "overlay", 0, &options);
    // Who waits for a lease does so until its holder lets go.
    let path = "/proc/sys/fs/lease-break-time";
    must(fs::write(path, "1000"), path);
}

fn kind_of_root() -> String {
    const MOUNTS: &str = "/proc/mounts";
    let mounts = must(fs::read_to_string(MOUNTS), MOUNTS);
    let mounts = mounts.lines().map(|line| line.split(' '));
    let mut kinds =
        mounts.filter_map(|mut words| (words.nth(1) == Some("/")).then(|| words.next()));
    kinds.next_back().flatten().expect("a root").to_string()
}

fn signals(all: &[c_int]) {
    let set = all.iter().fold(0u64, |set, signal| set | 1 << (signal - 1));
    let block = [0, &raw const set as u64, 0, 8];
    must(call(Sys::rt_sigprocmask, block), "the mask");
}

fn children() -> Vec<Child> {
    let [disk, memory] = PLACES;
    vec![
        Child::new("that writes to a disk", || bytes(disk)),
        Child::new("that writes to memory", || bytes(memory)),
        Child::new("that lists a directory of a disk", || listing(disk)),
        Child::new("that lists one in memory", || listing(memory)),
        Child::new("with locks on a disk", || locked(disk)),
        Child::new("with locks in memory", || locked(memory)),
        Child::new("with leases on a disk", || leased(disk)),
        Child::new("with leases in memory", || leased(memory)),
        Child::new("that sends files of a disk", || sent(disk)),
        Child::new("that sends files in memory", || sent(memory)),
        Child::new("that shares a file", shared),
        Child::new("with devices", devices),
        Child::new("with places", places),
        Child::new("that signals", signaling),
        Child::new("with a pipe", piped),
        Child::new("with FIFOs on a disk", || fifos::meets(disk)),
        Child::new("with FIFOs in memory", || fifos::meets(memory)),
        Child::new("that waits at FIFOs of a disk", || fifos::waits(disk)),
        Child::new("that waits at FIFOs in memory", || fifos::waits(memory)),
        Child::new("that watches a disk", || watching::events(disk)),
        Child::new("that watches memory", || watching::events(memory)),
        Child::new("with a reader that waits", watching::waits),
        Child::new("with many watches", || watching::many(PLACES)),
        Child::new("that reads what the kernel writes", reading::texts),
        Child::new("that reads a long table", reading::pieces),
        Child::new("that hears of news", reading::news),
        Child::new("that sets something", reading::settings),
        Child::new("that looks into memory", reading::memory),
        Child::new("with files that are gone", reading::gone),
        Child::new("with files about descriptors", reading::descriptors),
        Child::new("that reads the log", logging::reads_on),
        Child::new("with a reader of the log that waits", logging::waits),
        Child::new("that reads lines of the log", logging::reads_lines),
        Child::new("that clears the log", logging::clears),
        Child::new("that maps files of a disk", || mapped::stores(disk)),
        Child::new("that maps files in memory", || mapped::stores(memory)),
        Child::new("that keeps files open on a disk", || {
            mapped::keeps_open(disk)
        }),
        Child::new("that keeps files open in memory", || {
            mapped::keeps_open(memory)
        }),
        Child::new("that maps a sealed file", mapped::sealed),
        Child::new("with a file in locked memory", || mapped::locked(disk)),
        Child::new("with sockets on a disk", || bound::at_paths(disk)),
        Child::new("with sockets in memory", || bound::at_paths(memory)),
        Child::new("with a line that is half typed", ptys::line),
        Child::new("that waits for a terminal", ptys::polled),
        Child::new("with a terminal that is full", ptys::full),
        Child::new("with a terminal that is stopped", ptys::stopped),
        Child::new("with a master that reads packets", ptys::packets),
        Child::new("with terminals that others left", ptys::left),
        Child::new("with jobs on a terminal", ptys::jobs),
        Child::new("with terminals that have names", ptys::named),
        Child::new("with a terminal that has no name", ptys::unmounted),
        Child::new("with shared memory", sysv::segments),
        Child::new("with semaphores", sysv::semaphores),
        Child::new("with queues of messages", sysv::messages),
        Child::new("whose semaphores never rest", waits::never_rest),
        Child::new("with a line at a semaphore", waits::in_line),
        Child::new("whose waits fail", waits::give_up),
        Child::new("whose threads share semaphores", waits::share),
        Child::new("with IPC namespaces", sysv::apart),
        Child::new("with message queues", queues::kept),
        Child::new("with queues that somebody waits for", queues::waited_for),
        Child::new("with queues that tell of messages", queues::told),
        Child::new("with queues of its own namespace", queues::apart),
        Child::new("that makes calls of Epitaph's own", native::calls),
        Child::new("with a translator", native::translator),
        Child::new("with limits on files of a disk", || domains::files(disk)),
        Child::new("with limits on files in memory", || domains::files(memory)),
        Child::new("with limits on whom it reaches", domains::scoped),
        Child::new("with many files", many),
        Child::new("with requests that wait", requests::waits),
        Child::new("that unmapped a ring", requests::unmapped),
        Child::new("with threads in io_getevents", requests::hears),
        Child::new("that submits transfers", || requests::transfers(disk)),
        Child::new("with limits on files of an overlay", || {
            domains::files(OVERLAY)
        }),
        Child::new("that writes to an overlay", || bytes(OVERLAY)),
        Child::new("that lists a directory of one", || listing(OVERLAY)),
        Child::new("with locks on one", || locked(OVERLAY)),
        Child::new("with leases on one", || leased(OVERLAY)),
        Child::new("that sends files of one", || sent(OVERLAY)),
        Child::new("with FIFOs on one", || fifos::meets(OVERLAY)),
        Child::new("that waits at FIFOs of one", || fifos::waits(OVERLAY)),
        Child::new("that watches one", || watching::events(OVERLAY)),
        Child::new("that maps files of one", || mapped::stores(OVERLAY)),
        Child::new("that keeps files of one open", || {
            mapped::keeps_open(OVERLAY)
        }),
        Child::new("with sockets on one", || bound::at_paths(OVERLAY)),
    ]
}

fn open(path: &str, options: &mut OpenOptions) -> File {
    must(options.open(path), path)
}

fn new(path: &str) -> File {
    let options = &mut File::options();
    open(path, options.read(true).write(true).create(true))
}

fn line(number: u32) -> String {
    format!("line {number:05}\n")
}

fn all_lines(number: u32) -> String {
    (1..=number).map(line).collect()
}

/// Writes to files with and without a name, reads, and runs what somebody
/// writes to.
fn bytes(place: &str) -> impl FnMut() {
    const LINE: u64 = 11;
    const O_APPEND: u64 = 0o2000;
    const F_CREATED_QUERY: u64 = 1028;
    let path = format!("{place}/bytes");
    let mut appended = open(&path, File::options().read(true).append(true).create(true));
    let mut reader = open(&path, File::options().read(true));
    let name = format!("{place}/removed");
    let mut removed = new(&name);
    must(fs::remove_file(&name), &name);
    // One that gets its name at the end.
    let options = &mut File::options();
    let unnamed = options.read(true).write(true);
    let mut unnamed = open(place, unnamed.custom_flags(O_TMPFILE | O_DIRECTORY));
    let program = format!("{place}/program");
    must(fs::copy("/proc/self/exe", &program), &program);
    let busy = open(&program, File::options().write(true));
    let mut number = 0;
    let place = place.to_string();
    move || {
        number += 1;
        let line = line(number);
        for file in [&mut appended, &mut removed, &mut unnamed] {
            must(file.write_all(line.as_bytes()), "writing");
        }
        let mut read = String::new();
        must(reader.read_to_string(&mut read), "reading");
        expect(&read, &line, "what comes next in a file");
        for file in [&appended, &removed, &unnamed] {
            let mut all = vec![0; (LINE * u64::from(number)) as usize];
            must(file.read_exact_at(&mut all, 0), "reading all");
            let is_same = all == all_lines(number).as_bytes();
            expect(is_same, true, "the bytes of a file");
            let len = must(file.metadata(), "a file").len();
            expect(len, all.len() as u64, "the length of a file");
        }
        let flags = control(&appended, F_GETFL, 0);
        expect(flags.map(|flags| flags & O_APPEND), Ok(O_APPEND), "flags");
        for (file, created) in [(&appended, 1), (&reader, 0)] {
            let answer = control(file, F_CREATED_QUERY, 0);
            expect(answer, Ok(created), "whether it made the file");
        }
        let name = text(&program);
        let runs = [at(&name), 0, 0];
        const ETXTBSY: i32 = 26;
        expect(call(Sys::execve, runs), Err(ETXTBSY), "a program in use");
        let _ = &busy;
        if number == KERNELS + 1 {
            const AT_EMPTY_PATH: u64 = 0x1000;
            let name = format!("{place}/named");
            let (none, to) = (text(""), text(&name));
            let from = unnamed.as_raw_fd() as u64;
            let args = [from, at(&none), CWD, at(&to), AT_EMPTY_PATH];
            must(call(Sys::linkat, args), "a name");
            let has = must(fs::read_to_string(&name), &name);
            expect(has, all_lines(number), "a file that got its name");
        }
    }
}

/// Reads a directory in parts, and sees each name once.
fn listing(place: &str) -> impl FnMut() {
    const FILES: usize = 1000;
    let path = format!("{place}/listed");
    make(&path);
    for number in 0..FILES {
        let name = format!("{path}/a-name-of-some-length-{number:05}");
        must(File::create(&name), &name);
    }
    let directory = must(File::open(&path), &path);
    let mut wanted = names(&path);
    wanted.extend([".".into(), "..".into()]);
    let mut seen = Vec::new();
    let mut number = 0;
    move || {
        number += 1;
        let is_last = number == KERNELS + 1;
        let mut parts = 0;
        while is_last || parts < 2 {
            let mut entries = vec![0u8; 2048];
            let args = [
                directory.as_raw_fd() as u64,
                entries.as_mut_ptr() as u64,
                entries.len() as u64,
            ];
            let len = must(call(Sys::getdents64, args), "getdents64") as usize;
            if len == 0 {
                break;
            }
            seen.extend(names_of(&entries[..len]));
            parts += 1;
        }
        if is_last {
            let all: BTreeSet<_> = seen.iter().cloned().collect();
            expect(all.len(), seen.len(), "a name is there twice");
            expect(all == wanted, true, "a name is missing");
        } else {
            expect(seen.len() < wanted.len(), true, "some is left to read");
        }
    }
}

/// Those in a buffer of `getdents64`.
fn names_of(mut entries: &[u8]) -> Vec<std::ffi::OsString> {
    use std::os::unix::ffi::OsStringExt;
    let mut names = Vec::new();
    while !entries.is_empty() {
        let len = u16::from_ne_bytes([entries[16], entries[17]]) as usize;
        let name = entries[19..len].split(|&byte| byte == 0);
        let name = { name }.next().expect("a name").to_vec();
        names.push(std::ffi::OsString::from_vec(name));
        entries = &entries[len..];
    }
    names
}

fn control(file: &File, command: u64, arg: u64) -> Result<u64, i32> {
    call(Sys::fcntl, [file.as_raw_fd() as u64, command, arg])
}

/// `struct flock` of `len` bytes from `start` on.
fn span(kind: u64, start: u64, len: u64) -> [u64; 4] {
    [kind, start, len, 0]
}

fn lock(file: &File, command: u64, span: &mut [u64; 4]) -> Result<u64, i32> {
    control(file, command, span.as_mut_ptr() as u64)
}

fn flock(file: &File, how: u64) -> Result<u64, i32> {
    call(Sys::flock, [file.as_raw_fd() as u64, how])
}

/// Holds locks of each kind that keep others out, and lets those go on that
/// waited for one since before the last kernel.
fn locked(place: &str) -> impl FnMut() {
    let path = format!("{place}/locked");
    let file = new(&path);
    let other = new(&path);
    must(flock(&file, LOCK_EX), "flock");
    must(lock(&file, F_SETLK, &mut span(F_WRLCK, 0, 4)), "F_SETLK");
    must(lock(&file, F_SETLK, &mut span(F_RDLCK, 6, 2)), "F_SETLK");
    let mut own = span(F_WRLCK, 100, 0);
    must(lock(&file, F_OFD_SETLK, &mut own), "F_OFD_SETLK");
    let mut waiting: Option<[Pid; 2]> = None;
    let mut number = 0;
    move || {
        number += 1;
        expect(flock(&other, LOCK_SH | LOCK_NB), Err(EAGAIN), "flock");
        let pid = u64::from(process::id());
        let none = u64::from(u32::MAX);
        let wanted = [
            (0, Some((F_WRLCK, 0, 4, pid))),
            (4, None),
            (7, Some((F_RDLCK, 6, 2, pid))),
            (8, None),
            (5000, Some((F_WRLCK, 100, 0, none))),
        ];
        for (byte, wanted) in wanted {
            let mut found = span(F_WRLCK, byte, 1);
            must(lock(&other, F_OFD_GETLK, &mut found), "F_OFD_GETLK");
            let [kind, start, len, owner] = found;
            let found = (kind & 0xffff, start, len, owner & none);
            let is_free = found.0 == F_UNLCK;
            expect((!is_free).then_some(found), wanted, "who has a byte");
        }
        if let Some(pids) = waiting.take() {
            for pid in pids {
                let args = [pid as u64, 0, sys::WNOHANG as u64, 0];
                expect(call(Sys::wait4, args), Ok(0), "one still waits");
            }
            must(flock(&file, LOCK_UN), "flock");
            must(lock(&file, F_SETLK, &mut span(F_UNLCK, 0, 4)), "F_SETLK");
            for pid in pids {
                expect(sys::exit_code(sys::wait(pid)), Some(0), "a waiter");
            }
            must(flock(&file, LOCK_EX), "flock again");
            must(lock(&file, F_SETLK, &mut span(F_WRLCK, 0, 4)), "F_SETLK");
        } else if number < KERNELS {
            waiting = Some([
                waiter(&path, |file| flock(file, LOCK_EX)),
                waiter(&path, |file| lock(file, F_SETLKW, &mut span(F_WRLCK, 2, 1))),
            ]);
        }
    }
}

/// A process that waits for what `take` does with the file at `path`, once it
/// does.
fn waiter(path: &str, take: impl Fn(&File) -> Result<u64, i32>) -> Pid {
    let pid = sys::spawn(|| {
        let file = new(path);
        must(take(&file), "taking a lock");
        0
    });
    sleeps(pid);
    pid
}

/// Returns once `pid` sleeps in a call.
fn sleeps(pid: Pid) {
    let path = format!("/proc/{pid}/stat");
    pty::expect_soon(
        || {
            let stat = must(fs::read_to_string(&path), &path);
            stat.rsplit(") ")
                .next()
                .and_then(|rest| rest.chars().next())
        },
        Some('S'),
        "a process that waits",
    );
}

/// Holds leases, hears of who wants one gone, and lets that one in under the
/// next kernel.
fn leased(place: &str) -> impl FnMut() {
    let path = format!("{place}/leased");
    must(fs::write(&path, "leased"), &path);
    let file = open(&path, File::options().read(true));
    let take = |file: &File| {
        must(control(file, F_SETLEASE, F_RDLCK), "F_SETLEASE");
        must(control(file, F_SETSIG, TOLD as u64), "F_SETSIG");
    };
    take(&file);
    let mut waiting: Option<Pid> = None;
    let mut number = 0;
    move || {
        number += 1;
        if let Some(pid) = waiting.take() {
            expect(
                control(&file, F_GETLEASE, 0),
                Ok(F_UNLCK),
                "a lease to give",
            );
            const POLL_MSG: i32 = 3;
            let told = cases::signals::take(TOLD);
            expect(told.code, POLL_MSG, "why it hears of the file");
            let args = [pid as u64, 0, sys::WNOHANG as u64, 0];
            expect(call(Sys::wait4, args), Ok(0), "one still waits");
            must(control(&file, F_SETLEASE, F_UNLCK), "F_SETLEASE");
            expect(sys::exit_code(sys::wait(pid)), Some(0), "a writer");
            take(&file);
        } else {
            expect(control(&file, F_GETLEASE, 0), Ok(F_RDLCK), "a lease");
            if number > KERNELS {
                return;
            }
            let pid = sys::spawn(|| {
                open(&path, File::options().write(true));
                0
            });
            sleeps(pid);
            waiting = Some(pid);
        }
    }
}

/// Has files open that only a message has, one with locks and one with a lease.
/// They keep others out meanwhile, until whoever receives them closes them.
fn sent(place: &str) -> impl FnMut() {
    let [path, lent] = ["sent", "lent"].map(|name| format!("{place}/{name}"));
    must(fs::write(&path, "0123456789"), &path);
    must(fs::write(&lent, "lent"), &lent);
    let (near, far) = must(UnixStream::pair(), "two sockets");
    let (near, far) = (OwnedFd::from(near), OwnedFd::from(far));
    let other = new(&path);
    let send = {
        let (path, lent) = (path.clone(), lent.clone());
        move |number: u32| {
            let mut file = new(&path);
            let mut read = vec![0; number as usize];
            must(file.read_exact(&mut read), "reading");
            must(flock(&file, LOCK_EX | LOCK_NB), "flock");
            let mut own = span(F_WRLCK, 3, 2);
            must(lock(&file, F_OFD_SETLK, &mut own), "F_OFD_SETLK");
            let leased = open(&lent, File::options().read(true));
            must(control(&leased, F_SETLEASE, F_RDLCK), "F_SETLEASE");
            must(control(&leased, F_SETSIG, TOLD as u64), "F_SETSIG");
            send_files(&near, b".", &[&file.into(), &leased.into()]);
        }
    };
    let mut number = 0;
    move || {
        if number > 0 {
            expect(flock(&other, LOCK_EX | LOCK_NB), Err(EAGAIN), "flock");
            let mut found = span(F_WRLCK, 4, 1);
            must(lock(&other, F_OFD_GETLK, &mut found), "F_OFD_GETLK");
            let [kind, start, len, _] = found;
            let found = (kind & 0xffff, start, len);
            expect(found, (F_WRLCK, 3, 2), "who has a byte");
            let options = &mut File::options();
            let options = options.write(true).custom_flags(O_NONBLOCK);
            let written = options.open(&lent).map_err(|why| why.raw_os_error());
            expect(written.err(), Some(Some(EAGAIN)), "a lease");
            cases::signals::take(TOLD);

            let (_, _, files) = receive_files(&far, &mut [0], 64, 0);
            let Ok([file, leased]) = <[_; 2]>::try_from(files) else {
                cases::fail("a message without its files");
            };
            let mut read = String::new();
            must(File::from(file).read_to_string(&mut read), "reading");
            expect(read, "0123456789"[number as usize..].into(), "the rest");
            let leased = File::from(leased);
            expect(control(&leased, F_GETLEASE, 0), Ok(F_UNLCK), "a lease");
            drop(leased);

            must(flock(&other, LOCK_EX | LOCK_NB), "a file that is closed");
            must(flock(&other, LOCK_UN), "flock");
            open(&lent, File::options().write(true));
        }
        number += 1;
        send(number);
    }
}

/// Has a file open together with a child, under two numbers.
fn shared() -> impl FnMut() {
    let path = "/disk/opened/shared";
    let text: Vec<u8> = (0..100).collect();
    must(fs::write(path, &text), path);
    let file = open(path, File::options().read(true));
    let again = must(file.try_clone(), "dup");
    let read = |mut file: &File| {
        let mut byte = [0];
        must(file.read_exact(&mut byte), "reading a byte");
        byte[0]
    };
    let mut number = 0;
    let of_child = must(file.try_clone(), "dup");
    let child = Child::new("that has the same file", || {
        const PR_SET_PDEATHSIG: u64 = 1;
        must(call(Sys::prctl, [PR_SET_PDEATHSIG, 9]), "PR_SET_PDEATHSIG");
        let mut next = 0;
        move || {
            expect(read(&of_child), next, "what the child reads");
            next += 3;
        }
    });
    move || {
        // The child has read once already, as it began.
        if number > 0 {
            child.look();
        }
        expect(read(&file), number * 3 + 1, "what the parent reads");
        expect(read(&again), number * 3 + 2, "what it reads as another");
        number += 1;
    }
}

fn devices() -> impl FnMut() {
    let devices = ["/dev/null", "/dev/zero", "/dev/full", "/dev/urandom"];
    let [mut null, mut zero, mut full, mut random] =
        devices.map(|path| open(path, File::options().read(true).write(true)));
    let mut log = open("/dev/kmsg", File::options().write(true));
    // One with a number above the limit that the process has from then on.
    let high = control(&null, F_DUPFD_CLOEXEC, 700);
    let high = must(high, "F_DUPFD_CLOEXEC") as i32;
    let limit = [100u64, 1024];
    const RLIMIT_NOFILE: u64 = 7;
    let args = [0, RLIMIT_NOFILE, limit.as_ptr() as u64, 0];
    must(call(Sys::prlimit64, args), "prlimit64");
    // SAFETY: the descriptor is nobody else's.
    let mut high = unsafe { File::from_raw_fd(high) };
    move || {
        for file in [&mut null, &mut high] {
            expect(file.write(b"gone").ok(), Some(4), "writing to nothing");
            expect(file.read(&mut [0; 4]).ok(), Some(0), "reading nothing");
        }
        let mut bytes = [1; 64];
        must(zero.read_exact(&mut bytes), "/dev/zero");
        expect(bytes, [0; 64], "zeros");
        let result = full.write(b"no").err();
        let why = result.and_then(|why| why.raw_os_error());
        expect(why, Some(ENOSPC), "a full device");
        must(random.read_exact(&mut bytes), "/dev/urandom");
        expect(bytes != [0; 64], true, "random bytes");
        must(log.write_all(b"opened_stay: the log is open"), "/dev/kmsg");
    }
}

/// Descriptors that only stand for a place, also one that has no name.
fn places() -> impl FnMut() {
    let [disk, memory] = PLACES;
    let path = |path: &str| {
        // The standard library leaves `O_PATH` out of its flags with some C
        // libraries.
        let fd = must(pty::open(path, O_PATH), path);
        // SAFETY: the descriptor is nobody else's.
        unsafe { File::from_raw_fd(fd) }
    };
    let directory = format!("{disk}/below");
    make(&directory);
    must(fs::write(format!("{directory}/file"), "found"), "a file");
    let name = text(&directory);
    // The mount itself, not a copy of it that is in no place.
    let tree = must(call(Sys::open_tree, [CWD, at(&name), 0]), "open_tree");
    // SAFETY: the descriptor is nobody else's.
    let tree = unsafe { File::from_raw_fd(tree as i32) };
    let directory = path(&directory);
    let gone = format!("{memory}/gone");
    must(fs::create_dir(&gone), &gone);
    let removed = path(&gone);
    must(fs::remove_dir(&gone), &gone);
    move || {
        let read = call(Sys::read, [directory.as_raw_fd() as u64, 0, 0]);
        expect(read, Err(EBADF), "reading from a place");
        let open = |at_: &File, name: &str| {
            let name = text(name);
            call(Sys::openat, [at_.as_raw_fd() as u64, at(&name), 0, 0])
        };
        for place in [&directory, &tree] {
            let fd = must(open(place, "file"), "a file below a place");
            // SAFETY: the descriptor is nobody else's.
            let mut file = unsafe { File::from_raw_fd(fd as i32) };
            let mut found = String::new();
            must(file.read_to_string(&mut found), "reading");
            expect(found.as_str(), "found", "a file below a place");
        }
        expect(
            open(&removed, "file"),
            Err(ENOENT),
            "in a place that is gone",
        );
    }
}

/// Says whom a file is to signal: itself, a group, and one that has ended.
fn signaling() -> impl FnMut() {
    let own = u64::from(process::id());
    let terminal = |owner: u64| {
        let options = &mut File::options();
        let file = open("/dev/console", options.read(true).custom_flags(O_NONBLOCK));
        must(control(&file, F_SETOWN, owner), "F_SETOWN");
        file
    };
    let to_itself = terminal(own);
    must(control(&to_itself, F_SETSIG, TOLD as u64), "F_SETSIG");
    must(control(&to_itself, F_SETFL, O_ASYNC), "O_ASYNC");
    // The group of the first process.
    let to_group = terminal(0u64.wrapping_sub(1));
    let ended = sys::spawn(|| 0);
    let to_nobody = {
        let file = new("/run/opened/signals");
        must(control(&file, F_SETOWN, ended as u64), "F_SETOWN");
        file
    };
    // `F_GETOWN_EX` says of what kind one was that is gone.
    let (tell, told) = std::sync::mpsc::channel();
    let (end, is_over) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        tell.send(must(call(Sys::gettid, []), "gettid")).unwrap();
        let _ = is_over.recv();
    });
    let thread_id = must(told.recv(), "a thread");
    must(call(Sys::setpgid, [ended as u64; 2]), "setpgid");
    let gone = [thread_id as i32, ended, ended];
    let to_gone = [0, 1, 2].map(|kind: i32| {
        let file = new(&format!("/run/opened/signals-{kind}"));
        let owner = [kind, gone[kind as usize]];
        let result = control(&file, F_SETOWN_EX, owner.as_ptr() as u64);
        must(result, "F_SETOWN_EX");
        file
    });
    drop(end);
    thread.join().expect("the thread ends");
    expect(sys::exit_code(sys::wait(ended)), Some(0), "a child");
    let owner_of = |file: &File| {
        let mut owner = [0i32; 2];
        let result = control(file, F_GETOWN_EX, owner.as_mut_ptr() as u64);
        must(result, "F_GETOWN_EX");
        owner
    };
    // Somebody may have joined it before it has left.
    until("a thread is gone", || owner_of(&to_gone[0]) == [0, 0]);
    move || {
        for (file, kind) in to_gone.iter().zip(0..) {
            expect(owner_of(file), [kind, 0], "the kind of one that is gone");
        }
        expect(control(&to_itself, F_GETOWN, 0), Ok(own), "F_GETOWN");
        let signal = control(&to_itself, F_GETSIG, 0);
        expect(signal, Ok(TOLD as u64), "F_GETSIG");
        let flags = must(control(&to_itself, F_GETFL, 0), "F_GETFL");
        expect(flags & O_ASYNC, O_ASYNC, "O_ASYNC");
        expect(owner_of(&to_group), [2, 1], "a group");
        expect(control(&to_nobody, F_GETOWN, 0), Ok(0), "one that ended");
    }
}

/// Has one end of a pipe signal what comes in at the other, and holds a lock on
/// it.
fn piped() -> impl FnMut() {
    let (reader, writer) = must(std::io::pipe(), "a pipe");
    let mut reader = File::from(OwnedFd::from(reader));
    let mut writer = File::from(OwnedFd::from(writer));
    let own = u64::from(process::id());
    must(control(&reader, F_SETOWN, own), "F_SETOWN");
    must(control(&reader, F_SETSIG, TOLD as u64), "F_SETSIG");
    must(control(&reader, F_SETFL, O_ASYNC), "O_ASYNC");
    must(flock(&reader, LOCK_EX), "flock");
    move || {
        must(writer.write_all(b"in"), "writing to a pipe");
        const POLL_IN: i32 = 1;
        let told = cases::signals::take(TOLD);
        expect(told.code, POLL_IN, "why it hears of the pipe");
        let mut bytes = [0; 2];
        must(reader.read_exact(&mut bytes), "reading from a pipe");
        expect(&bytes, b"in", "what came through a pipe");
    }
}

/// So many that a wrong estimate of what they take shows.
fn many() -> impl FnMut() {
    const FILES: usize = 900;
    let open: Vec<File> = (0..FILES)
        .map(|number| {
            let file = new(&format!("{}/many-{number}", PLACES[number % 2]));
            must(flock(&file, LOCK_SH), "flock");
            must((&file).write_all(&number.to_ne_bytes()), "writing");
            file
        })
        .collect();
    move || {
        for (number, mut file) in open.iter().enumerate() {
            let mut bytes = [0; 8];
            must(file.read_exact_at(&mut bytes, 0), "reading");
            expect(usize::from_ne_bytes(bytes), number, "one of many files");
            expect(file.read(&mut bytes).ok(), Some(0), "the end of a file");
        }
    }
}

/// The locks of the machine without their numbers, as none has to be first.
fn locks() -> Vec<String> {
    let path = "/proc/locks";
    let text = must(fs::read_to_string(path), path);
    let mut all: Vec<String> = text.lines().map(without_number).collect();
    all.sort();
    all
}

/// The lines of [`locks`] for those who wait for a lease.
fn waiters() -> Vec<String> {
    let mut all = locks();
    all.retain(|line| line.starts_with("-> "));
    all
}

fn without_number(line: &str) -> String {
    let rest = line.split_once(": ").map(|(_, rest)| rest);
    rest.unwrap_or(line).to_string()
}

/// What the kernel says of the files of `children`, and of the locks.
fn describe(children: &[Child]) -> Vec<(String, String)> {
    let mut all = vec![("/proc/locks".to_string(), locks().join("\n"))];
    let requests = "/proc/sys/fs/aio-nr";
    let count = must(fs::read_to_string(requests), requests);
    all.push((requests.to_string(), count));
    for kind in ["shm", "sem", "msg"] {
        let path = format!("/proc/sysvipc/{kind}");
        let text = must(fs::read_to_string(&path), &path);
        all.push((path, text));
    }
    all.extend(queues::listed());
    for child in children {
        let directory = format!("/proc/{}/fd", child.pid);
        for name in names(&directory) {
            let name = name.to_string_lossy().into_owned();
            let path = format!("{directory}/{name}");
            let link = must(fs::read_link(&path), &path);
            all.push((path, format!("{link:?}")));
            let path = format!("/proc/{}/fdinfo/{name}", child.pid);
            let text = must(fs::read_to_string(&path), &path);
            let (locks, lines): (Vec<&str>, Vec<&str>) =
                text.lines().partition(|line| line.starts_with("lock:"));
            let mut locks: Vec<String> = locks
                .iter()
                .map(|line| without_number(&line["lock:".len()..]))
                .collect();
            locks.sort();
            all.push((path, format!("{}\n{}", lines.join("\n"), locks.join("\n"))));
        }
    }
    all
}
