//! Has filesystems go on that programs serve, under one kernel after another,
//! with their servers and those who use them. Programs change files all the
//! while, each change once, and the servers count that they get it once. Others
//! have files open, mapped, watched and without a name, run one, and are half
//! through a directory. Whoever is in the middle of a call as a kernel starts
//! has its result under the next one: a socket that gets its name there,
//! linked requests of `io_uring`, a script whose interpreter is there, and
//! programs whose core dumps go there. An overlay has files of a server below,
//! and a program runs from another. One server has its files on a disk, which it
//! has open and nobody else gets for itself. A server that keeps locks itself knows
//! who has them under every kernel, and others wait for them meanwhile. In the
//! end each server has every file forgotten that the kernel looked up.
//!
//! No kernel starts while a server owes an answer.

use std::collections::BTreeSet;
use std::env;
use std::ffi::{c_int, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cases::corefile::{self, DUMPED, PATTERN, SIGQUIT};
use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLIN};
use cases::identity::{expect, must};
use cases::kept_locks::{self, Kind};
use cases::kernel_log::KernelLog;
use cases::namespaces::umount;
use cases::nfs_use::{same, Mapped};
use cases::raw::{at, call, text, Sys, EAGAIN, EBUSY};
use cases::served::{self, done, mount as mount_served, open_device, Answer, Hook, Server, Setup};
use cases::served::{Tree, S_IFDIR, S_IFREG};
use cases::supervise::{end_with_parent, poll, put_down, ready, shared, until};
use cases::uring::{sqe, Op, Ring, Sqe, Time};
use cases::watches::{Inotify, IN_MODIFY};
use cases::{fail, sys};
use disk::layers::{self, Below};
use disk::next::{self, say, Next};
use disk::stay::{self, compare, make, mount, unmount, Child, BIND, NODEV, NOEXEC, NOSUID, WAIT};
use fuse::proto::Wire;
use fuse::proto::{
    flags, fopen, Opcode, PollIn, PollOut, PollWakeup, WriteIn, POLL_SCHEDULE_NOTIFY, ROOT,
};

/// How many kernels they go on under.
const KERNELS: u32 = 4;
/// The kernel under which another filesystem comes.
const JOINED: u32 = 2;
/// The kernel that gets no more memory to go on with than was counted.
const TIGHT: u32 = 3;
/// The one that does not start as long as a server says nothing.
const SILENT: u32 = 3;

/// A server that keeps nothing here.
const PLAIN: &str = "/tmp/plain";
/// One whose names and attributes hold, and that gets writes late.
const CACHED: &str = "/tmp/cached";
/// One that takes a while for each name.
const SLOW: &str = "/tmp/slow";
/// One that says when a file is ready, and reads through a second device.
const POLLED: &str = "/tmp/polled";
/// One that keeps the locks itself.
const LOCKS: &str = "/tmp/locks";
/// One on a disk, which gets what is written to its file as well.
const ON_DISK: &str = "/tmp/on_disk";
/// That disk, and the file that it is on.
const DISK: &str = "/dev/loop0";
const IMAGE: &str = "/tmp/image";
const LATER: &str = "/tmp/later";
const OVER: &str = "/tmp/over";
/// Where a part of a filesystem is mounted once more.
const AGAIN: &str = "/tmp/again";

/// What an overlay has below.
const LAYER: &str = "layer";

/// What this program does as the interpreter of a script.
const CHECK: &str = "check";

const PAGE: usize = 4096;
const LINES: usize = 40_000;
const NAMES: usize = 300;
const CHANGERS: usize = 2;
/// How much a call writes, which takes a server several requests.
const LARGE: usize = 300 << 10;
/// How long the slow server takes for a name.
const SLOWLY: Duration = Duration::from_millis(4);
/// How long a program may take for one turn of what it does.
const LONG: Duration = Duration::from_secs(30);
const ENODEV: i32 = 19;
/// `O_RDWR | O_CREAT | O_EXCL`.
const NEW: u32 = 0o302;
/// Where a server's counters have how many files it still has to remember.
const REMEMBERED: usize = 63;

/// What the servers and those who use them count.
type Counters = &'static [AtomicU64; 64];

fn main() -> ! {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some(WAIT) => stay::answer(|| ()),
        Some(CHECK) => check(&args),
        _ => {}
    }
    let bare = NOSUID | NODEV | NOEXEC;
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare, "");
    mount("tmpfs", "/tmp", "tmpfs", NOSUID | NODEV, "");
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    let next = Next::on_disk();
    stay::begin();
    let servers = [PLAIN, CACHED, SLOW].map(Counted::start);
    make(AGAIN);
    mount(&format!("{CACHED}/many"), AGAIN, "", BIND, "");
    let polled = Child::new("that serves through another device", serves_polled);
    let of_disk = Child::new("that serves files on a disk", serves_disk);
    let locked = kept_locks::spawn(LOCKS, files_to_lock, |_| ());
    let mut others = Vec::new();
    let children = [
        Child::new("with a file open", opened),
        Child::new("with a file without a name", hides),
        Child::new("that maps a file", maps),
        Child::new("that is half through a directory", lists),
        Child::new("that watches a file", watches),
        Child::new("that waits for a file to be ready", polls),
        Child::new("that writes to a disk of a server", writes_to_disk),
        Child::new("that has locks", locks),
        Child::new("that others wait for", lets_wait),
        Child::running(
            "that runs from a server",
            &format!("{CACHED}/program"),
            || (),
        ),
        Child::new("with an overlay on a server", || layers::uses(below(PLAIN))),
        Child::running(
            "that runs from an overlay",
            &layers::path("program"),
            || {
                layers::merge(&below(CACHED), "runs");
            },
        ),
    ];
    let loops = Loops::start(&servers);
    // After all others, as whoever has the device open is a server and never
    // waits for one to be done.
    let (over, later) = (is_over(), open_device());
    for number in 1..=KERNELS {
        match number {
            TIGHT => next.load_with(number, "epitaph.handover=tight"),
            _ => next.load(number),
        }
        if number == SILENT {
            refused_for_an_answer();
        }
        let seen = look();
        start();
        next::look_at_count(number);
        children.iter().for_each(Child::look);
        polled.look();
        of_disk.look();
        loops.go_on();
        compare(&seen, &look());
        let read = (&over).read(&mut [0; 1 << 14]);
        let read = read.map_err(|why| why.raw_os_error());
        expect(read.err(), Some(Some(ENODEV)), "a device that is over");
        if number == JOINED {
            others.push(joins(&later));
        }
        say(&format!("files of programs are kept under kernel {number}"));
    }
    loops.end(&servers);
    children.into_iter().for_each(Child::end);
    for on in [AGAIN, PLAIN, CACHED, SLOW, POLLED, ON_DISK, LOCKS, LATER] {
        if let Some(server) = servers.iter().find(|server| server.on == on) {
            server.has_forgotten();
        }
        must(unmount(on, 0), on);
    }
    expect(open_alone(), Ok(()), "the disk of no filesystem");
    drop(later);
    others.push(locked);
    others.extend(servers.map(|server| server.pid));
    for server in others {
        expect(sys::exit_code(sys::wait(server)), Some(0), "a server");
    }
    polled.end();
    of_disk.end();
    say(&format!(
        "files of programs went on under {KERNELS} kernels"
    ));
    loop {
        thread::park();
    }
}

fn with(more: u64) -> Setup {
    let mut setup = Setup::default();
    setup.flags |= more;
    setup
}

fn one_file(tree: &mut Tree) {
    tree.put("file", S_IFREG | 0o644, b"text");
}

/// A server that counts the requests of each kind that it gets.
struct Counted {
    on: &'static str,
    pid: sys::Pid,
    counts: Counters,
}

impl Counted {
    fn start(on: &'static str) -> Counted {
        let counts = shared::<64>();
        let mut setup = Setup::default();
        if on == CACHED {
            setup.flags |= flags::WRITEBACK_CACHE;
            (setup.entry_valid, setup.attr_valid) = (1000, 1000);
        }
        let own = must(env::current_exe(), "this program");
        let own = must(fs::read(own), "this program");
        let fill = move |tree: &mut Tree| {
            tree.put("program", S_IFREG | 0o755, &own);
            let script = format!("#!{on}/program {CHECK}\n");
            tree.put("script", S_IFREG | 0o755, script.as_bytes());
            fill_layer(tree, &own);
            for name in ["open", "mapped"] {
                tree.put(name, S_IFREG | 0o644, &numbers());
            }
            tree.put("watched", S_IFREG | 0o644, b"");
            tree.put("many", S_IFDIR | 0o755, b"");
            for number in 0..NAMES {
                tree.put(&format!("many/file_{number}"), S_IFREG | 0o644, b"");
            }
        };
        let hook: Hook = Box::new(move |request, tree| {
            counts[request.header.opcode as usize].fetch_add(1, Ordering::Relaxed);
            let is = |op| request.is(op);
            if is(Opcode::Statfs) {
                let nodes = tree.nodes.iter();
                let known = nodes.filter(|(&id, node)| id != ROOT && node.lookups != 0);
                counts[REMEMBERED].store(known.count() as u64, Ordering::Relaxed);
            }
            let takes_long = [Opcode::Lookup, Opcode::Mknod, Opcode::Create, Opcode::Open];
            // So that somebody is in the middle of a call as a kernel starts.
            if on == SLOW && takes_long.into_iter().any(is) || request.header.unique % 64 == 0 {
                thread::sleep(SLOWLY);
            }
            None
        });
        let pid = served::spawn(on, setup, fill, hook);
        Counted { on, pid, counts }
    }

    fn count(&self, op: Opcode) -> u64 {
        self.counts[op as usize].load(Ordering::Relaxed)
    }

    /// Waits until the kernel has told the server that nobody knows any of its
    /// files any more.
    fn has_forgotten(&self) {
        let (path, mut stats) = (text(self.on), [0u64; 15]);
        until("the end of what was looked up", || {
            must(fs::write("/proc/sys/vm/drop_caches", "2"), "drop_caches");
            let args = [at(&path), stats.as_mut_ptr() as u64];
            must(call(Sys::statfs, args), "statfs");
            self.counts[REMEMBERED].load(Ordering::Relaxed) == 0
        });
    }
}

fn numbers() -> Vec<u8> {
    let lines = (0..LINES).map(|number| format!("{number}\n"));
    lines.collect::<String>().into_bytes()
}

/// What the kernel says of the mounts and of files.
fn look() -> Vec<(String, String)> {
    let mounts = "/proc/self/mountinfo";
    let mut seen = vec![(mounts.into(), must(fs::read_to_string(mounts), mounts))];
    for path in [
        format!("{CACHED}/many"),
        format!("{AGAIN}/file_7"),
        format!("{PLAIN}/program"),
    ] {
        let file = must(fs::metadata(&path), &path);
        seen.push((path, format!("{:?} {}", file.file_type(), file.len())));
    }
    seen
}

/// What the kernel says would keep the next one from going on.
fn in_the_way() -> String {
    let path = "/sys/kernel/epitaph_handover";
    must(fs::read_to_string(path), path)
}

/// Starts the next kernel. A server that always gets more to do may put it off,
/// but nobody who uses one.
fn start() {
    let (mut busy, mut log) = (0, KernelLog::from_now());
    while next::reboot() == Err(EBUSY) {
        busy += 1;
        let is_stuck = |line: &String| {
            let ways = [
                "does not come to rest",
                "has yet to answer POLL",
                "has yet to answer SETLKW",
            ];
            ways.iter().any(|way| line.contains(way))
        };
        if let Some(line) = log.find(is_stuck) {
            fail(line);
        }
        if busy == 5 {
            say(&format!("in the way is {:?}", in_the_way()));
            fail("the next kernel does not start");
        }
    }
    if busy != 0 {
        say(&format!("{busy} starts were refused before one"));
    }
}

/// Changes files over and over until `is_over`, each of which fails if it
/// happens twice, and counts in `done` how often it did all of them.
fn change(on: &str, number: usize, is_over: &AtomicU64, done: &AtomicU64) {
    let name = |what: &str| format!("{on}/{what}{number}");
    let (dir, file, other) = (name("dir"), name("file"), name("other"));
    let large = vec![number as u8 + 1; LARGE];
    while is_over.load(Ordering::Relaxed) == 0 {
        must(fs::create_dir(&dir), "mkdir");
        let how = OpenOptions::new()
            .append(true)
            .read(true)
            .create_new(true)
            .open(&file);
        let mut open = must(how, "a new file");
        expect(must(open.write(&large), "write"), LARGE, "what is written");
        for _ in 0..4 {
            must(open.write_all(b"end"), "an append");
        }
        must(open.sync_all(), "fsync");
        must(fs::rename(&file, &other), "rename");
        let wanted = [&large[..], &b"end".repeat(4)].concat();
        same("a file", &must(fs::read(&other), "read"), &wanted);
        let mut last = [0; 3];
        must(open.read_exact_at(&mut last, LARGE as u64), "pread");
        must(fs::remove_file(&other), "unlink");
        must(fs::remove_dir(&dir), "rmdir");
        done.fetch_add(1, Ordering::Relaxed);
    }
}

/// Programs that do the same over and over, and count how often.
struct Loops {
    is_over: &'static AtomicU64,
    counts: Counters,
    /// What each does, and the counter that it has.
    all: Vec<(String, usize, sys::Pid)>,
}

impl Loops {
    fn start(servers: &[Counted]) -> Loops {
        let counts = shared::<64>();
        let mut loops = Loops {
            is_over: &counts[0],
            counts,
            all: Vec::new(),
        };
        for on in servers[..2].iter().map(|server| server.on) {
            for number in 0..CHANGERS {
                let what = format!("changes of {on}");
                loops.add(&what, move |over, count| change(on, number, over, count));
            }
        }
        loops.add("names of sockets", binds);
        loops.add("linked requests", |over, count| links(over, count, true));
        loops.add("linked requests after a timer", |over, count| {
            links(over, count, false)
        });
        loops.add("scripts", scripts);
        loops.add("core dumps", dumps);
        loops
    }

    fn add(&mut self, what: &str, run: impl FnOnce(&'static AtomicU64, &'static AtomicU64)) {
        let counter = self.all.len() + 1;
        let (is_over, count) = (self.is_over, &self.counts[counter]);
        let pid = sys::spawn(|| {
            end_with_parent();
            run(is_over, count);
            0
        });
        self.all.push((what.to_string(), counter, pid));
    }

    fn go_on(&self) {
        for (what, counter, _) in &self.all {
            let (count, begun) = (&self.counts[*counter], Instant::now());
            let before = count.load(Ordering::Relaxed);
            while count.load(Ordering::Relaxed) == before {
                if begun.elapsed() > LONG {
                    fail(format!("{what}: not within {LONG:?}"));
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    /// Ends all, and looks whether each server got every change once.
    fn end(self, servers: &[Counted]) {
        self.is_over.store(1, Ordering::Relaxed);
        for (what, counter, pid) in &self.all {
            expect(sys::exit_code(sys::wait(*pid)), Some(0), what);
            let count = self.counts[*counter].load(Ordering::Relaxed);
            say(&format!("{what}: {count}"));
        }
        for (at, server) in servers[..2].iter().enumerate() {
            let own = 1 + at * CHANGERS..1 + (at + 1) * CHANGERS;
            let wanted = own
                .map(|own| self.counts[own].load(Ordering::Relaxed))
                .sum();
            for op in [Opcode::Mkdir, Opcode::Create, Opcode::Unlink, Opcode::Rmdir] {
                // The one that hides a file did that as well.
                let hides = server.on == CACHED && [Opcode::Create, Opcode::Unlink].contains(&op);
                expect(server.count(op), wanted + u64::from(hides), &op.name());
            }
            let renames = server.count(Opcode::Rename) + server.count(Opcode::Rename2);
            expect(renames, wanted, "RENAME");
        }
        for server in servers {
            expect(server.count(Opcode::Interrupt), 0, "INTERRUPT");
        }
    }
}

/// Gives sockets names, for which the server makes a file and is asked for it.
fn binds(is_over: &AtomicU64, count: &AtomicU64) {
    let path = format!("{SLOW}/socket");
    while is_over.load(Ordering::Relaxed) == 0 {
        let socket = must(UnixListener::bind(&path), "bind");
        must(fs::remove_file(&path), "unlink");
        drop(socket);
        count.fetch_add(1, Ordering::Relaxed);
    }
}

/// Has a ring make a file and remove it, twice in one chain of requests, and
/// waits for that in the kernel if it `waits`. If it does not, the chain begins
/// once a timer runs out, at the end of whatever call the program makes just
/// then. Nothing else here has to do with the server.
fn links(is_over: &AtomicU64, count: &AtomicU64, waits: bool) {
    const REMOVES: [bool; 4] = [false, true, false, true];
    const TIMER: u64 = 9;
    const ETIME: i32 = 62;
    let ring = Ring::new(8);
    let soon = Time::millis(2);
    let timer = Sqe::new(Op::TIMEOUT, TIMER).at(soon.address(), 1);
    let path = text(&format!("{SLOW}/linked_{waits}"));
    let request = |number: usize| {
        let op = match REMOVES[number] {
            true => Op::UNLINKAT,
            false => Op::OPENAT,
        };
        let own = Sqe::new(op, number as u64).fd(-100).at(at(&path), 0);
        match REMOVES[number] {
            true => own,
            false => Sqe {
                len: 0o600,
                ..own.op_flags(NEW)
            },
        }
    };
    while is_over.load(Ordering::Relaxed) == 0 {
        let [first, second, third] = [0, 1, 2].map(|number| request(number).with(sqe::IO_LINK));
        let chain = [
            // Which ends with an error, and the others go on all the same.
            timer.with(sqe::IO_HARDLINK),
            first,
            second,
            third,
            request(3),
        ];
        if waits {
            ring.start(&chain[1..]);
        } else {
            ring.start(&chain);
            while ring.ready() < chain.len() as u32 {
                let _ = call(Sys::getppid, [0u64; 0]);
            }
            let timed_out = cases::uring::brief(&ring.wait());
            expect(timed_out, (TIMER, -ETIME), "a timer");
        }
        for (number, removes) in REMOVES.into_iter().enumerate() {
            let (data, result) = cases::uring::brief(&ring.wait());
            if data != number as u64 || result < 0 || removes && result != 0 {
                fail(format!("linked request {number}: {result} for {data}"));
            }
            if !removes {
                // SAFETY: the ring opened it for this program alone.
                drop(unsafe { OwnedFd::from_raw_fd(result) });
            }
        }
        count.fetch_add(1, Ordering::Relaxed);
    }
}

/// Runs a script of the slow server, whose interpreter is there too.
fn scripts(is_over: &AtomicU64, count: &AtomicU64) {
    let strings = |all: &[&str]| -> Vec<CString> { all.iter().map(|one| text(one)).collect() };
    let addresses = |all: &[CString]| -> Vec<u64> {
        let all = all.iter().map(|one| one.as_ptr() as u64);
        all.chain([0]).collect()
    };
    let path = format!("{SLOW}/script");
    while is_over.load(Ordering::Relaxed) == 0 {
        let child = sys::spawn(|| {
            let (args, vars) = (
                strings(&[&path, "one", "two words"]),
                strings(&["MARK=here"]),
            );
            let (args_at, vars_at) = (addresses(&args), addresses(&vars));
            let all = [
                args[0].as_ptr() as u64,
                args_at.as_ptr() as u64,
                vars_at.as_ptr() as u64,
            ];
            fail(format!("a script: {:?}", call(Sys::execve, all)));
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "a script");
        count.fetch_add(1, Ordering::Relaxed);
    }
}

/// What the interpreter of the script looks at.
fn check(args: &[String]) -> ! {
    let script = format!("{SLOW}/script");
    let wanted = [CHECK, &script, "one", "two words"];
    let is_right = args[1..] == wanted && env::var("MARK").as_deref() == Ok("here");
    process::exit(i32::from(!is_right));
}

/// Has programs end with a core dump into a file of the slow server in the
/// middle of other calls. One that would make its last call again, and not
/// dump, goes on. Nothing else here has to do with the server.
fn dumps(is_over: &AtomicU64, count: &AtomicU64) {
    let (made, begun) = ("/tmp/made", shared::<1>());
    corefile::set(PATTERN, &format!("{SLOW}/core"));
    while is_over.load(Ordering::Relaxed) == 0 {
        begun[0].store(0, Ordering::Relaxed);
        let child = sys::spawn(|| {
            end_with_parent();
            corefile::limit(1 << 20);
            loop {
                must(fs::create_dir(made), "mkdir");
                begun[0].store(1, Ordering::Relaxed);
                must(fs::remove_dir(made), "rmdir");
            }
        });
        until("a program that is to dump", || {
            begun[0].load(Ordering::Relaxed) != 0
        });
        must(call(Sys::kill, [child as u64, SIGQUIT as u64]), "kill");
        expect(sys::wait(child), SIGQUIT | DUMPED, "how it ended");
        // It may have been between the two.
        let _ = fs::remove_dir(made);
        count.fetch_add(1, Ordering::Relaxed);
        // A dump that has begun cannot wait, so without end they would always
        // have something for the server to do.
        thread::sleep(Duration::from_millis(10));
    }
    let dump = must(fs::read(format!("{SLOW}/core")), "a core dump");
    expect(dump.get(..4), Some(&b"\x7fELF"[..]), "a core dump");
}

/// Has a file open and changes it.
fn opened() -> impl FnMut() {
    let path = format!("{CACHED}/open");
    let file = OpenOptions::new().read(true).write(true).open(&path);
    let file = must(file, &path);
    let (mut text, mut turn) = (numbers(), 0);
    move || {
        turn += 1;
        let mut is = vec![0; text.len()];
        must(file.read_exact_at(&mut is, 0), "read");
        same("an open file", &is, &text);
        same("one that is opened", &must(fs::read(&path), &path), &text);
        let piece = format!("turn {turn} ");
        let at = turn * PAGE - 3;
        text[at..at + piece.len()].copy_from_slice(piece.as_bytes());
        must(file.write_all_at(piece.as_bytes(), at as u64), "write");
        // It has a new end that the server hears of late.
        text.extend_from_slice(piece.as_bytes());
        let end = text.len() - piece.len();
        must(file.write_all_at(piece.as_bytes(), end as u64), "write");
        expect(
            must(file.metadata(), "fstat").len(),
            text.len() as u64,
            "its size",
        );
    }
}

/// Has a file open that has no name any more.
fn hides() -> impl FnMut() {
    let path = format!("{CACHED}/gone");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    let file = must(options.open(&path), &path);
    must(fs::remove_file(&path), &path);
    let mut text = Vec::new();
    move || {
        let mut is = vec![0; text.len()];
        must(file.read_exact_at(&mut is, 0), "read");
        same("a file without a name", &is, &text);
        expect(Path::new(&path).exists(), false, "whether it has its name");
        must(file.write_all_at(&[b'x'; 5000], text.len() as u64), "write");
        text.extend([b'x'; 5000]);
    }
}

/// Changes a file by a mapping, which has no descriptor.
fn maps() -> impl FnMut() {
    let mut text = numbers();
    let path = format!("{CACHED}/mapped");
    let file = OpenOptions::new().read(true).write(true).open(&path);
    let mapped = Mapped::new(&must(file, &path), text.len());
    let mut turn = 0;
    move || {
        turn += 1;
        let mut is = vec![0; text.len()];
        mapped.get(0, &mut is);
        same("a mapped file", &is, &text);
        for at in [turn * PAGE + 5, text.len() - 100 * turn] {
            text[at] = b'A' + turn as u8;
            mapped.put(at, &text[at..=at]);
        }
    }
}

/// Is in a directory and reads some names of it under each kernel.
fn lists() -> impl FnMut() {
    let path = format!("{CACHED}/many");
    must(env::set_current_dir(&path), &path);
    let directory = must(File::open("."), "the directory");
    let mut names = BTreeSet::new();
    let mut turns = 0;
    move || {
        turns += 1;
        // All others at the end.
        let mut left = if turns > KERNELS { usize::MAX } else { 1 };
        while left != 0 {
            let more = stay::entries(&directory, 1024);
            left = if more.is_empty() { 0 } else { left - 1 };
            for name in more {
                expect(names.insert(name.clone()), true, &name);
            }
        }
        expect(Path::new("file_7").exists(), true, "a name in it");
        if turns > KERNELS {
            names.retain(|name| name.starts_with("file_"));
            expect(names.len(), NAMES, "how many names there were");
        }
    }
}

/// Watches a file that it changes by another name.
fn watches() -> impl FnMut() {
    let path = format!("{CACHED}/watched");
    let inotify = Inotify::open();
    let watch = inotify.add(&path, IN_MODIFY);
    move || {
        let file = OpenOptions::new().write(true).open(&path);
        must(must(file, &path).write_all(b"changed"), "write");
        let events = inotify.wait();
        let is = |event: &cases::watches::Event| (event.wd, event.mask) == (watch, IN_MODIFY);
        expect(events.iter().all(is), true, "what a watch tells");
    }
}

/// Serves a file that is ready once somebody writes `1` to it. The connection
/// began with a device that nobody reads, and that goes away under the second
/// kernel.
fn serves_polled() -> impl FnMut() {
    const CLONE: u64 = 0x8004_e500;
    must(fs::create_dir_all(POLLED), POLLED);
    let first = open_device();
    must(mount_served(&first, POLLED, &with(0)), "a mount");
    let second = open_device();
    let of = first.as_raw_fd() as u32;
    let args = [second.as_raw_fd() as u64, CLONE, &raw const of as u64];
    must(call(Sys::ioctl, args), "FUSE_DEV_IOC_CLONE");
    let server = Server::serve(second, POLLED, with(0), served::honest());
    one_file(&mut server.tree());
    let device = server.device.clone();
    let (mut revents, mut watched) = (0, 0);
    server.set_hook(Box::new(move |call, _| {
        if call.is(Opcode::Poll) {
            let how: PollIn = call.head();
            if how.flags & POLL_SCHEDULE_NOTIFY != 0 {
                watched = how.kh;
            }
            let padding = 0;
            return Some(done(&PollOut { revents, padding }));
        }
        if call.is(Opcode::Write) {
            revents = u32::from(call.body.last() == Some(&b'1')) * EPOLLIN;
            let wakeup = PollWakeup { kh: watched }.to_bytes();
            must(served::send(&device, 0, 1, &wakeup), "a wakeup");
        }
        None
    }));
    let (mut first, mut turn) = (Some(first), 0);
    move || {
        turn += 1;
        if turn == 3 {
            drop(first.take());
        }
        // The server is there as long as this has it.
        let _ = &server;
    }
}

/// Serves a filesystem on a disk, and writes there whatever it gets for its file,
/// at the same place.
fn serves_disk() -> impl FnMut() {
    const LOOP_SET_FD: u64 = 0x4c00;
    let writable = |path: &str| {
        let open = OpenOptions::new().read(true).write(true).open(path);
        must(open, path)
    };
    must(fs::write(IMAGE, vec![0; 1 << 20]), IMAGE);
    let (image, disk) = (writable(IMAGE), writable(DISK));
    let args = [
        disk.as_raw_fd() as u64,
        LOOP_SET_FD,
        image.as_raw_fd() as u64,
    ];
    must(call(Sys::ioctl, args), "LOOP_SET_FD");
    make(ON_DISK);
    let (device, setup) = (open_device(), || Setup {
        options: "blksize=1024".into(),
        ..with(0)
    });
    let mounted = served::mount_disk(&device, DISK, ON_DISK, &setup());
    must(mounted, "a mount of a disk");
    let server = Server::serve(device, ON_DISK, setup(), served::honest());
    one_file(&mut server.tree());
    let below = must(disk.try_clone(), "dup");
    server.set_hook(Box::new(move |call, _| {
        if call.is(Opcode::Write) {
            let how: WriteIn = call.head();
            let bytes = &call.body[call.body.len() - how.size as usize..];
            must(below.write_all_at(bytes, how.offset), "a write to the disk");
        }
        None
    }));
    move || {
        must(disk.sync_all(), "fsync of the disk");
        // The server is there as long as this has it.
        let _ = &server;
    }
}

/// Writes to the file of the server that is on a disk, which nobody can have for
/// itself meanwhile.
fn writes_to_disk() -> impl FnMut() {
    const LEN: usize = 512;
    let path = format!("{ON_DISK}/file");
    let file = OpenOptions::new().read(true).write(true).open(&path);
    let file = must(file, &path);
    let disk = must(File::open(DISK), DISK);
    let mut turn = 0;
    move || {
        for before in 0..turn {
            let mut is = [0; LEN];
            must(disk.read_exact_at(&mut is, (before * LEN) as u64), DISK);
            same("what is on a disk", &is, &[before as u8 + 1; LEN]);
        }
        let bytes = [turn as u8 + 1; LEN];
        must(file.write_all_at(&bytes, (turn * LEN) as u64), &path);
        turn += 1;
        let on = must(file.metadata(), "fstat").dev();
        let own = must(disk.metadata(), "fstat").rdev();
        expect(on, own, "the device of a file on a disk");
        expect(open_alone(), Err(EBUSY), "who else has the disk");
    }
}

/// Opens the disk with a claim that no other one may have, and closes it.
fn open_alone() -> Result<(), i32> {
    const O_EXCL: i32 = 0o200;
    let mut options = OpenOptions::new();
    let open = options.read(true).custom_flags(O_EXCL).open(DISK);
    open.map(drop)
        .map_err(|why| why.raw_os_error().unwrap_or_default())
}

/// Waits with `epoll` for a file that its server says is ready, while a thread
/// waits with `poll` all the time, also as a kernel starts.
fn polls() -> impl FnMut() {
    let path = format!("{POLLED}/file");
    let file = OpenOptions::new().read(true).write(true).open(&path);
    let file = must(file, &path);
    let (same, told) = (must(file.try_clone(), "dup"), Arc::new(AtomicU64::new(0)));
    let tells = told.clone();
    thread::spawn(move || loop {
        let fd = same.as_raw_fd();
        if poll(fd, EPOLLIN, LONG) != 0 {
            tells.fetch_add(1, Ordering::Relaxed);
            until("the end of what a thread saw", || ready(fd, EPOLLIN) == 0);
        }
    });
    // SAFETY: a new descriptor.
    let epoll = unsafe { OwnedFd::from_raw_fd(epoll_create1(0)) };
    epoll_add(epoll.as_raw_fd(), file.as_raw_fd(), EPOLLIN, 7);
    move || {
        let events = |wait: c_int| epoll_events(epoll.as_raw_fd(), wait);
        expect(events(0), vec![], "a file that is not ready");
        let before = told.load(Ordering::Relaxed);
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(Duration::from_millis(20));
                must(file.write_all_at(b"1", 0), "write");
            });
            expect(events(5000), vec![(EPOLLIN, 7)], "one that is ready");
        });
        until("a thread that sees the same", || {
            told.load(Ordering::Relaxed) != before
        });
        must(file.write_all_at(b"0", 0), "write");
        until("the end of that", || events(0).is_empty());
    }
}

fn files_to_lock(tree: &mut Tree) {
    for kind in Kind::ALL {
        for name in [locked_as(kind), waited_for_as(kind)] {
            tree.put(&name, S_IFREG | 0o644, b"");
        }
    }
}

fn locked_as(kind: Kind) -> String {
    format!("locked_{kind:?}")
}

fn waited_for_as(kind: Kind) -> String {
    format!("waited_for_{kind:?}")
}

fn to_lock(name: &str) -> File {
    let path = format!("{LOCKS}/{name}");
    must(OpenOptions::new().read(true).write(true).open(&path), &path)
}

/// Has a lock of each kind that keeps others out under each kernel, and that it
/// can let go of. The last time it closes the files instead.
fn locks() -> impl FnMut() {
    let take = |kind: Kind| {
        let file = to_lock(&locked_as(kind));
        expect(kind.take(&file, false), 0, "a lock");
        (kind, file)
    };
    let mut all = Vec::from(Kind::ALL.map(take));
    let mut turns = 0;
    // What another program hears that wants the same lock.
    let other = |kind: Kind| {
        let pid = sys::spawn(|| {
            let file = to_lock(&locked_as(kind));
            let error = kind.take(&file, false);
            // A server hears of no other end of a lock of an open file.
            if error == 0 && kind == Kind::File {
                return kind.let_go(&file);
            }
            error
        });
        sys::exit_code(sys::wait(pid))
    };
    move || {
        turns += 1;
        for (kind, file) in &all {
            expect(other(*kind), Some(EAGAIN), "a lock that is taken");
            expect(kind.let_go(file), 0, "the end of a lock");
            expect(other(*kind), Some(0), "a lock that is free");
            // The file of the other one closes a little later.
            until("a lock that is free again", || kind.take(file, false) == 0);
        }
        if turns > KERNELS {
            for (kind, file) in all.drain(..) {
                if kind == Kind::File {
                    expect(kind.let_go(&file), 0, "the end of a lock");
                }
                drop(file);
                until("the end of a file", || other(kind) == Some(0));
            }
        }
    }
}

/// Has locks that other programs wait for as a kernel starts, and gives them to
/// those under the next one.
fn lets_wait() -> impl FnMut() {
    let counts = shared::<64>();
    let all = Kind::ALL.map(|kind| {
        let file = to_lock(&waited_for_as(kind));
        expect(kind.take(&file, false), 0, "a lock");
        let [turn, taken] = [0, 1].map(|at| &counts[2 * kind as usize + at]);
        sys::spawn(|| {
            end_with_parent();
            let file = to_lock(&waited_for_as(kind));
            // Once at the start and once under each kernel.
            for number in 1..=1 + u64::from(KERNELS) {
                expect(kind.take(&file, true), 0, "a wait for a lock");
                taken.store(number, Ordering::Relaxed);
                expect(kind.let_go(&file), 0, "the end of a lock");
                until("the next turn", || turn.load(Ordering::Relaxed) == number);
            }
            0
        });
        (kind, file, turn, taken)
    });
    let mut turns = 0;
    move || {
        turns += 1;
        for (kind, file, turn, taken) in &all {
            // It waits by now, whichever kernel it began under.
            thread::sleep(Duration::from_millis(10));
            expect(taken.load(Ordering::Relaxed), turns - 1, "who has a lock");
            expect(kind.let_go(file), 0, "the end of a lock");
            until("a lock for who waits", || {
                taken.load(Ordering::Relaxed) == turns
            });
            expect(kind.take(file, true), 0, "a wait for a lock");
            turn.store(turns, Ordering::Relaxed);
        }
    }
}

/// What an overlay has below: a directory of the server that is at `on`.
fn below(on: &str) -> Below {
    Below {
        directory: format!("{on}/{LAYER}"),
        text: numbers(),
        names: NAMES,
        kernels: KERNELS,
    }
}

fn fill_layer(tree: &mut Tree, program: &[u8]) {
    let mut put = |name: &str, mode, data: &[u8]| tree.put(&format!("{LAYER}{name}"), mode, data);
    put("", S_IFDIR | 0o755, b"");
    put("/program", S_IFREG | 0o755, program);
    put("/gone", S_IFREG | 0o644, &numbers());
    for number in 0..=KERNELS {
        put(&format!("/copied_{number}"), S_IFREG | 0o644, &numbers());
    }
    put("/many", S_IFDIR | 0o755, b"");
    for number in 0..NAMES {
        put(&format!("/many/file_{number}"), S_IFREG | 0o644, b"");
    }
}

/// The device of a filesystem that is mounted no more.
fn is_over() -> File {
    let device = open_device();
    make(OVER);
    must(mount_served(&device, OVER, &with(0)), "a mount");
    must(umount(OVER, 0), "umount");
    device
}

/// Mounts a filesystem with a device that was open before the last start.
fn joins(device: &File) -> sys::Pid {
    make(LATER);
    must(mount_served(device, LATER, &with(0)), "a mount");
    let own = must(device.try_clone(), "the same device");
    let server = served::spawn_for(own, with(0), one_file, served::honest());
    let path = format!("{LATER}/file");
    expect(must(fs::read(&path), &path), b"text".to_vec(), &path);
    server
}

/// Programs do not rest while one waits for a server that says nothing.
fn refused_for_an_answer() {
    const ON: &str = "/tmp/silent";
    let setup = Setup {
        open_flags: fopen::DIRECT_IO,
        ..Setup::default()
    };
    let hook: Hook = Box::new(|request, _| request.is(Opcode::Read).then_some(Answer::None));
    let server = served::spawn(ON, setup, one_file, hook);
    let path = format!("{ON}/file");
    let reader = sys::spawn(|| i32::from(fs::read(&path).is_err()));
    let why = format!("fuse.served: {server} fuse_stays has yet to answer READ");
    let begun = Instant::now();
    loop {
        let lines = in_the_way();
        if lines.contains(&why) {
            break;
        }
        if begun.elapsed() > LONG {
            fail(format!("the server is not among {lines:?}"));
        }
        thread::sleep(Duration::from_millis(50));
    }
    let begun = Instant::now();
    expect(next::reboot(), Err(EBUSY), "a start without an answer");
    say(&format!("that was refused after {:?}", begun.elapsed()));
    put_down(server);
    put_down(reader);
    must(unmount(ON, 0), ON);
}
