//! Programs that take memory without end, one after the other, while others
//! keep writing, syncing and reading files. Each time the machine runs out,
//! those that offered to end do so, in the middle of such work, then the one
//! that takes it, and nobody else comes to harm.

use std::fs::{self, File};
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::become_user;
use cases::mount_fds::fsopen;
use cases::namespaces::{
    mount, unshare, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWUSER, MS_BIND, MS_PRIVATE,
    MS_REC,
};
use cases::net::{recv, MSG_DONTWAIT};
use cases::netlink::{open_of, Request, NLM_F_DUMP};
use cases::networks::{Machine, RTA_EXPIRES, RTA_PRIORITY};
use cases::nftables::{self, Batch};
use cases::raw::{at, call, text, Sys, CWD, EINVAL, ENOLCK, ENOMEM, ENOSPC};
use disk::written::{must, Rng};

const MIB: usize = 1 << 20;
const SIGKILL: i32 = 9;
const FSCONFIG_SET_STRING: u64 = 1;

/// How a program takes memory.
const HOGS: [&str; 19] = [
    "touch",
    "threads",
    "read",
    "vforks",
    "polls",
    "watchers",
    "arguments",
    "options",
    "mounts",
    "descriptors",
    "tables",
    "names",
    "texts",
    "dumps",
    "locks",
    "routes",
    "copies",
    "sets",
    "messages",
];
/// The role of a program that ends at once.
const NOTHING: &str = "nothing";
/// How many threads work on files meanwhile.
const WORKERS: usize = 2;
/// How many files each of them must have done after a program ended.
const ROUNDS: usize = 3;
/// How many programs that work on files, too, are to end before the one that
/// takes memory.
const VOLUNTEERS: usize = 3;
/// How much a user's program leaves, which a chain of children or threads that
/// wait then take in the kernel: more than the kernel keeps for itself.
const LEFT: usize = 12 * MIB;
const NOBODY: u32 = 65534;
/// How many threads wait at once, and for how many descriptors each, the most
/// that a user may ask for.
const POLLERS: usize = 64;
const DESCRIPTORS: u64 = 4096;
/// How many of them read the lists that they ask for.
const LISTERS: usize = 8;
/// A high number for a descriptor.
const HIGH: u64 = 1 << 19;
/// What is left for a long list, such as that of all who wait for one file:
/// less than it takes in one piece.
const LEFT_FOR_LISTS: usize = 4 * MIB;
/// How many threads send messages at once, how many each, and the longest.
const SENDERS: usize = 8;
const MESSAGES: usize = 200;
const LONGEST: usize = 8 * MIB;
const IPC_NOWAIT: u64 = 0o4000;
/// How many arguments a program is started with: almost as many as may be.
const ARGUMENTS: usize = 600_000;
/// How often an option of a filesystem is set, and with how long a value: more
/// in all than is left.
const OPTIONS: usize = 200_000;
const VALUE: usize = 240;
/// How many threads read a long table at once.
const READERS: usize = 32;
const MOUNTS: &str = "/mounts";
const QUEUES: &str = "/proc/sysvipc/msg";
const IPC_RMID: u64 = 0;
const EPOLL_CTL_ADD: u64 = 1;
const NETLINK_SOCK_DIAG: i32 = 4;
const BY_FAMILY: u16 = 20;
const AF_UNIX: u8 = 1;
/// How many locks a file gets: a list of all in one piece takes more than is
/// left.
const LOCKS: i64 = 70_000;
const F_DUPFD: u64 = 0;
const F_SETLK: u64 = 6;
const F_RDLCK: u16 = 0;
const F_UNLCK: u16 = 2;
const RLIMIT_STACK: u64 = 3;
/// How many routes go with an interface: a list of all in one piece takes more
/// than is left.
const ROUTES: u32 = 10_000;
/// How many routes of a kind there are where a change of one copies the list of
/// them, which takes most of what the kernel keeps for itself in one piece.
const COPIED: u32 = 15_000;
const LOOPBACK: &str = "lo";
/// How many numbers a set of nftables has, and how many fit into a message: a
/// table to find them takes more in one piece than is left.
const NUMBERS: u32 = 66_000;
const PER_MESSAGE: u32 = 4000;
/// How many threads change the names of one directory.
const NAMERS: usize = 600;
const RLIMIT_NOFILE: u64 = 7;
const POLLIN: u64 = 1;
const CLONE_VM: u64 = 0x100;
const CLONE_VFORK: u64 = 0x4000;
const SIGCHLD: u64 = 17;
const AT_REMOVEDIR: u64 = 0x200;

/// A field of `/proc/meminfo`, in bytes.
fn meminfo(field: &str) -> usize {
    let text = must(fs::read_to_string("/proc/meminfo"), "reading /proc/meminfo");
    let found = text
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|rest| rest.split_whitespace().next()?.parse::<usize>().ok());
    found.unwrap_or_else(|| fail(format!("/proc/meminfo has no {field}"))) * 1024
}

/// Takes a MiB at a time, up to more than there can be.
fn take(total: usize, how: &str) {
    let mut held = Vec::new();
    for _ in 0..2 * total / MIB {
        let mut more: Vec<u8> = Vec::with_capacity(MIB);
        if how == "read" {
            let mut zeroes = must(File::open("/dev/zero"), "opening /dev/zero");
            more.resize(MIB, 0);
            must(zeroes.read_exact(&mut more), "reading zeroes");
        } else {
            more.resize(MIB, 1);
        }
        held.push(black_box(more));
    }
}

/// Takes memory until no more than `left` is there.
fn take_all_but(left: usize) -> Vec<Vec<u8>> {
    let mut held = Vec::new();
    while meminfo("MemAvailable") > left {
        held.push(black_box(vec![1u8; MIB]));
    }
    held
}

/// Takes most of the memory, and has a child that does nothing but the same
/// as its parent, which waits in `vfork` for it, for as many as a user may
/// have. The last takes what is left.
fn take_by_vforks(total: usize) {
    become_user(NOBODY, NOBODY, &[]);
    let _held = take_all_but(LEFT);
    // Each child goes on with the stack of its parent, which never does.
    let vfork = || call(Sys::clone, [CLONE_VM | CLONE_VFORK | SIGCHLD, 0, 0, 0, 0]);
    loop {
        match vfork() {
            Ok(0) => {}
            Ok(_) => fail("a child came to its end"),
            Err(_) => return take(total, "touch"),
        }
    }
}

/// Waits for a file that is never ready, by as many descriptors as there may
/// be.
fn wait_in_vain(file: u64) {
    let asked = vec![file | POLLIN << 32; DESCRIPTORS as usize];
    let _ = call(Sys::ppoll, [asked.as_ptr() as u64, DESCRIPTORS, 0, 0, 0]);
}

/// Takes most of the memory, and has many threads wait for files. With
/// `shared` all wait for the same one, most of them before the memory is gone.
/// Then takes what is left.
fn take_by_waits(total: usize, shared: bool) {
    become_user(NOBODY, NOBODY, &[]);
    let most = [DESCRIPTORS; 2];
    let limit = [0, RLIMIT_NOFILE, most.as_ptr() as u64, 0];
    must_call(call(Sys::prlimit64, limit), "prlimit64");
    let new_file = || must_call(call(Sys::eventfd2, [0, 0]), "eventfd2");
    let file = new_file();
    let full = Barrier::new(POLLERS + 1);
    thread::scope(|scope| {
        for _ in 0..POLLERS {
            let wait = || {
                let file = if shared { file } else { new_file() };
                full.wait();
                wait_in_vain(file);
            };
            let small = thread::Builder::new().stack_size(128 << 10);
            must(small.spawn_scoped(scope, wait), "starting a thread");
        }
        let _held = if shared {
            full.wait();
            thread::sleep(Duration::from_secs(1));
            let held = take_all_but(LEFT_FOR_LISTS);
            for _ in 0..2 {
                scope.spawn(|| wait_in_vain(file));
            }
            held
        } else {
            let held = take_all_but(LEFT);
            full.wait();
            held
        };
        thread::sleep(Duration::from_secs(1));
        take(total, "touch");
    });
}

/// Starts itself with as many arguments as may be once most of the memory is
/// taken. The new program goes on to take the rest, or this one if there is no
/// memory for so many.
fn take_by_arguments(total: usize) {
    become_user(NOBODY, NOBODY, &[]);
    let stack = [64 * MIB as u64, u64::MAX];
    let limit = [0, RLIMIT_STACK, stack.as_ptr() as u64, 0];
    must_call(call(Sys::prlimit64, limit), "prlimit64");
    let me = c"/proc/self/exe".as_ptr() as u64;
    let mut arguments = vec![c"".as_ptr() as u64; ARGUMENTS];
    arguments[..2].copy_from_slice(&[me, c"touch".as_ptr() as u64]);
    arguments.push(0);
    let held = take_all_but(LEFT);
    let started = call(Sys::execve, [me, arguments.as_ptr() as u64, 0]);
    if started != Err(ENOMEM) {
        fail(format!("execve: {started:?}"));
    }
    take(total, "touch");
    drop(held);
}

/// Takes most of the memory and sets an option of a filesystem that is never
/// made again and again, as the root of a user namespace, until no more is
/// taken. Then takes what is left.
fn take_by_options(total: usize) {
    become_user(NOBODY, NOBODY, &[]);
    must_call(unshare(CLONE_NEWUSER | CLONE_NEWNS), "unshare");
    let context = must_call(fsopen("tmpfs"), "fsopen");
    let value = format!("{:0>VALUE$}\0", "755");
    let set = [
        context,
        FSCONFIG_SET_STRING,
        c"mode".as_ptr() as u64,
        value.as_ptr() as u64,
        0,
    ];
    let held = take_all_but(LEFT);
    for _ in 0..OPTIONS {
        match call(Sys::fsconfig, set) {
            Ok(_) => {}
            Err(EINVAL | ENOMEM) => break,
            Err(err) => fail(format!("fsconfig: {err}")),
        }
    }
    take(total, "touch");
    drop(held);
}

/// Mounts all there is once more until a namespace may have no more mounts, as
/// the root of a user namespace. Then takes most of the memory and has them
/// copied for another namespace, and takes what is left.
fn take_by_mounts(total: usize) {
    must(fs::create_dir_all(MOUNTS), "a place for mounts");
    become_user(NOBODY, NOBODY, &[]);
    must_call(unshare(CLONE_NEWUSER | CLONE_NEWNS), "unshare");
    must_call(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
    // Each time as many as before.
    loop {
        match mount("/", MOUNTS, "", MS_BIND | MS_REC) {
            Ok(_) => {}
            Err(ENOSPC) => break,
            Err(err) => fail(format!("a bind mount: {err}")),
        }
    }
    let held = take_all_but(LEFT);
    match unshare(CLONE_NEWNS) {
        Ok(_) | Err(ENOMEM) => {}
        Err(err) => fail(format!("unshare: {err}")),
    }
    take(total, "touch");
    drop(held);
}

/// Takes most of the memory and opens two descriptors with high numbers, whose
/// places in the table of the process take more than is left. Then takes what
/// is left.
fn take_by_descriptors(total: usize) {
    let most = [2 * HIGH; 2];
    let limit = [0, RLIMIT_NOFILE, most.as_ptr() as u64, 0];
    must_call(call(Sys::prlimit64, limit), "prlimit64");
    become_user(NOBODY, NOBODY, &[]);
    let file = must_call(call(Sys::eventfd2, [0, 0]), "eventfd2");
    let held = take_all_but(LEFT);
    for number in [HIGH / 2, HIGH] {
        match call(Sys::dup3, [file, number, 0]) {
            Ok(_) | Err(ENOMEM) => {}
            Err(err) => fail(format!("dup3: {err}")),
        }
    }
    take(total, "touch");
    drop(held);
}

/// Makes as many message queues as there may be, takes most of the memory and
/// has many threads read the table of them at once. Then takes what is left.
fn take_by_tables(total: usize) {
    become_user(NOBODY, NOBODY, &[]);
    let mut queues = Vec::new();
    while let Ok(id) = call(Sys::msgget, [0, 0o600]) {
        queues.push(id);
    }
    let held = take_all_but(LEFT);
    let start = Barrier::new(READERS);
    thread::scope(|scope| {
        for _ in 0..READERS {
            scope.spawn(|| {
                start.wait();
                let lines = count_lines(QUEUES);
                if lines <= queues.len() {
                    fail(format!("{lines} lines for {} queues", queues.len()));
                }
            });
        }
    });
    for &id in &queues {
        must_call(call(Sys::msgctl, [id, IPC_RMID, 0]), "IPC_RMID");
    }
    take(total, "touch");
    drop(held);
}

/// How many lines the file at `path` has.
fn count_lines(path: &str) -> usize {
    let mut file = must(File::open(path), path);
    let mut piece = [0; 4096];
    let mut lines = 0;
    loop {
        match must(file.read(&mut piece), path) {
            0 => return lines,
            len => lines += piece[..len].iter().filter(|it| **it == b'\n').count(),
        }
    }
}

/// Takes most of the memory, and has many threads wait for each other to
/// change the names of a directory. Then takes what is left.
fn take_by_names(total: usize) {
    let dir = "/out_of_memory-names";
    must(fs::create_dir(dir), "making a directory");
    let everyone = PermissionsExt::from_mode(0o777);
    must(fs::set_permissions(dir, everyone), "opening it to all");
    become_user(NOBODY, NOBODY, &[]);
    let full = Barrier::new(NAMERS + 1);
    thread::scope(|scope| {
        for number in 0..NAMERS {
            let full = &full;
            let change = move || {
                let path = text(&format!("{dir}/{number}"));
                full.wait();
                // They may fail for want of memory, and allocate nothing here.
                loop {
                    let _ = call(Sys::mkdirat, [CWD, at(&path), 0o700]);
                    let _ = call(Sys::unlinkat, [CWD, at(&path), AT_REMOVEDIR]);
                }
            };
            let small = thread::Builder::new().stack_size(64 << 10);
            must(small.spawn_scoped(scope, change), "starting a thread");
        }
        let _held = take_all_but(LEFT);
        full.wait();
        thread::sleep(Duration::from_secs(1));
        take(total, "touch");
    });
}

/// Takes most of the memory and has many threads read at once what `/proc`
/// says of an epoll that watches as many descriptors as there may be. Then
/// takes what is left.
fn take_by_texts(total: usize) {
    become_user(NOBODY, NOBODY, &[]);
    let most = [DESCRIPTORS; 2];
    let limit = [0, RLIMIT_NOFILE, most.as_ptr() as u64, 0];
    must_call(call(Sys::prlimit64, limit), "prlimit64");
    let epoll = must_call(call(Sys::epoll_create1, [0]), "epoll_create1");
    let file = must_call(call(Sys::eventfd2, [0, 0]), "eventfd2");
    // `struct epoll_event`, which says no more than that nothing is awaited.
    let nothing = [0u8; 16];
    // The threads need one each.
    for _ in 2 * POLLERS as u64..DESCRIPTORS {
        let other = must_call(call(Sys::fcntl, [file, F_DUPFD, 0]), "F_DUPFD");
        let add = [epoll, EPOLL_CTL_ADD, other, nothing.as_ptr() as u64];
        must_call(call(Sys::epoll_ctl, add), "EPOLL_CTL_ADD");
    }
    let path = format!("/proc/self/fdinfo/{epoll}");
    let held = take_all_but(LEFT);
    let start = Barrier::new(POLLERS);
    thread::scope(|scope| {
        for _ in 0..POLLERS {
            scope.spawn(|| {
                start.wait();
                let mut file = must(File::open(&path), &path);
                let mut piece = [0; 4096];
                loop {
                    match file.read(&mut piece) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(err) if err.raw_os_error() == Some(ENOMEM) => break,
                        Err(err) => fail(format!("{path}: {err}")),
                    }
                }
            });
        }
    });
    take(total, "touch");
    drop(held);
}

/// Makes many sockets, takes most of the memory and has many threads ask at
/// once for the list of them. Most never read it, and [`LISTERS`] read one
/// after the other, each in many parts, while the rest is taken.
fn take_by_dumps(total: usize) {
    become_user(NOBODY, NOBODY, &[]);
    let most = [DESCRIPTORS; 2];
    let limit = [0, RLIMIT_NOFILE, most.as_ptr() as u64, 0];
    must_call(call(Sys::prlimit64, limit), "prlimit64");
    // The threads need one each.
    let pair = |_| must(UnixStream::pair(), "a pair of sockets");
    let pairs = (DESCRIPTORS as usize - 2 * POLLERS) / 2;
    let _sockets: Vec<_> = (0..pairs).map(pair).collect();
    // `struct unix_diag_req` for all that is known of all of them.
    let mut wanted = vec![AF_UNIX, 0, 0, 0];
    wanted.extend([0xff; 4]);
    wanted.extend([0; 4]);
    wanted.extend(0x7fu32.to_ne_bytes());
    wanted.extend([0xff; 8]);
    let held = take_all_but(LEFT);
    let start = Barrier::new(POLLERS + 1);
    thread::scope(|scope| {
        for number in 0..POLLERS {
            let (start, wanted) = (&start, &wanted);
            let ask = move || {
                let mut diag = open_of(NETLINK_SOCK_DIAG, 0);
                start.wait();
                loop {
                    Request::new(BY_FAMILY, NLM_F_DUMP, 1, wanted).send(&diag);
                    if number >= LISTERS {
                        thread::sleep(Duration::from_secs(60));
                    }
                    // Up to the end of the list, or to a part that there is
                    // no memory for.
                    let mut part = [0; 32 << 10];
                    while recv(&diag, &mut part, MSG_DONTWAIT).is_ok() {}
                    diag = open_of(NETLINK_SOCK_DIAG, 0);
                }
            };
            let small = thread::Builder::new().stack_size(128 << 10);
            must(small.spawn_scoped(scope, ask), "starting a thread");
        }
        start.wait();
        thread::sleep(Duration::from_secs(1));
        take(total, "touch");
    });
    drop(held);
}

/// `struct flock`.
#[repr(C)]
struct Flock {
    kind: u16,
    whence: u16,
    start: i64,
    len: i64,
    pid: i32,
}

/// Takes most of the memory and locks every other byte of two files, of the
/// second by letting go of the bytes between, until no more is given. Then
/// takes what is left.
fn take_by_locks(total: usize) {
    become_user(NOBODY, NOBODY, &[]);
    let set = |file, kind, start, len| {
        let lock = Flock {
            kind,
            whence: 0,
            start,
            len,
            pid: 0,
        };
        match call(Sys::fcntl, [file, F_SETLK, &raw const lock as u64]) {
            Ok(_) => true,
            Err(ENOLCK) => false,
            Err(err) => fail(format!("F_SETLK: {err}")),
        }
    };
    let new_file = || {
        let name = c"locked".as_ptr() as u64;
        must_call(call(Sys::memfd_create, [name, 0]), "memfd_create")
    };
    let (parts, whole) = (new_file(), new_file());
    set(whole, F_RDLCK, 0, 2 * LOCKS);
    let held = take_all_but(LEFT_FOR_LISTS);
    // Linux finds the place of a lock before all others at once.
    for (file, kind) in [(parts, F_RDLCK), (whole, F_UNLCK)] {
        let mut starts = (0..LOCKS).rev();
        while starts.next().is_some_and(|at| set(file, kind, 2 * at, 1)) {}
    }
    take(total, "touch");
    drop(held);
}

/// Sends messages to no queue from many threads at once, each as long as there
/// is memory for, which the kernel has while it finds out. The limit on their
/// length is that of an IPC namespace of its own.
fn take_by_messages(total: usize) {
    must_call(unshare(CLONE_NEWIPC), "unshare");
    let longest = LONGEST.to_string();
    must(
        fs::write("/proc/sys/kernel/msgmax", longest),
        "raising a limit",
    );
    become_user(NOBODY, NOBODY, &[]);
    let mut message = vec![1u8; 8 + LONGEST];
    message[..8].copy_from_slice(&1u64.to_ne_bytes());
    let _held = take_all_but(LEFT);
    thread::scope(|scope| {
        for _ in 0..SENDERS {
            scope.spawn(|| {
                for _ in 0..MESSAGES {
                    let mut len = LONGEST as u64;
                    while send_nowhere(&message, len) == ENOMEM {
                        len /= 2;
                    }
                }
            });
        }
    });
    take(total, "touch");
}

/// Why a message with `len` bytes of `message` does not go to a queue that
/// there is not.
fn send_nowhere(message: &[u8], len: u64) -> i32 {
    match call(
        Sys::msgsnd,
        [i32::MAX as u64, message.as_ptr() as u64, len, IPC_NOWAIT],
    ) {
        Err(err @ (EINVAL | ENOMEM)) => err,
        sent => fail(format!("msgsnd: {sent:?}")),
    }
}

/// Gives an interface in a network of its own as many routes as a list of them
/// has no room for, takes most of the memory and shuts the interface down,
/// with which they go. Then takes what is left.
fn take_by_routes(total: usize) {
    let machine = alone();
    let to = |n| (Ipv4Addr::from(0x0a00_0000 + n).into(), None);
    machine.routes_with(LOOPBACK, (0..ROUTES).map(to));
    let lines = || machine.on(|| count_lines("/proc/self/net/route"));
    let before = lines();
    if before <= ROUTES as usize {
        fail(format!("{before} lines for {ROUTES} routes"));
    }
    let held = take_all_but(LEFT_FOR_LISTS);
    machine.lower(LOOPBACK);
    let left = lines();
    if left != 1 {
        fail(format!("{left} lines once the routes are gone"));
    }
    take(total, "touch");
    drop(held);
}

/// Gives an interface in a network of its own many routes of the kinds that a
/// change of one copies: those to one destination, with other metrics, and
/// those that end. Then adds more of each while another thread takes what is
/// left.
fn take_by_copies(total: usize) {
    let machine = alone();
    let to_one = |n| (Ipv4Addr::from(0x0a00_0000).into(), Some((RTA_PRIORITY, n)));
    let ending = |n: u32| {
        let to = Ipv6Addr::from((0xfd77 << 112) + u128::from(n));
        (to.into(), Some((RTA_EXPIRES, 900)))
    };
    machine.routes_with(LOOPBACK, (0..COPIED).map(to_one));
    machine.routes_with(LOOPBACK, (0..COPIED).map(ending));
    let _held = take_all_but(LEFT);
    thread::scope(|scope| {
        scope.spawn(|| take(total, "touch"));
        for n in COPIED..=u32::MAX {
            machine.routes_with(LOOPBACK, [to_one(n), ending(n)]);
        }
    });
}

/// A network of its own that belongs to an ordinary user, with an interface
/// that is up. The kernel of a disk need not have any other kind.
fn alone() -> Machine {
    become_user(NOBODY, NOBODY, &[]);
    must_call(unshare(CLONE_NEWUSER | CLONE_NEWNET), "unshare");
    let machine = Machine::new();
    machine.raise(LOOPBACK);
    machine
}

/// Gives a set of nftables in a network of its own many numbers, takes most of
/// the memory and adds one more, which comes in or is refused. Then takes what
/// is left.
fn take_by_sets(total: usize) {
    let machine = alone();
    Batch::new().table().set("many").load(&machine);
    for first in (0..NUMBERS).step_by(PER_MESSAGE as usize) {
        let numbers = first..NUMBERS.min(first + PER_MESSAGE);
        Batch::new().numbers("many", numbers).load(&machine);
    }
    let socket = nftables::open(&machine);
    let held = take_all_but(LEFT_FOR_LISTS);
    let one = NUMBERS..NUMBERS + 1;
    let errors = Batch::new().numbers("many", one).send(&socket);
    if !matches!(errors[..], [0 | ENOMEM]) {
        fail(format!("one more number: {errors:?}"));
    }
    take(total, "touch");
    drop(held);
}

fn must_call(result: Result<u64, i32>, what: &str) -> u64 {
    must(result.map_err(io::Error::from_raw_os_error), what)
}

fn hog(how: &str) -> ! {
    let total = meminfo("MemTotal");
    match how {
        "threads" => thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| take(total, how));
            }
        }),
        "vforks" => take_by_vforks(total),
        "polls" => take_by_waits(total, false),
        "watchers" => take_by_waits(total, true),
        "arguments" => take_by_arguments(total),
        "options" => take_by_options(total),
        "mounts" => take_by_mounts(total),
        "descriptors" => take_by_descriptors(total),
        "tables" => take_by_tables(total),
        "names" => take_by_names(total),
        "texts" => take_by_texts(total),
        "dumps" => take_by_dumps(total),
        "locks" => take_by_locks(total),
        "routes" => take_by_routes(total),
        "copies" => take_by_copies(total),
        "sets" => take_by_sets(total),
        "messages" => take_by_messages(total),
        _ => take(total, how),
    }
    fail("more memory than the machine has")
}

fn path_of(number: usize) -> PathBuf {
    PathBuf::from(format!("/out_of_memory-{number}"))
}

/// Writes files, syncs them and reads them back from the disk, until asked
/// to stop. Counts them in `done`.
fn work(number: usize, done: &AtomicUsize, stop: &AtomicBool) {
    let path = path_of(number);
    let mut round = 0;
    while !stop.load(Ordering::Relaxed) {
        let data = Rng((number << 32 | round) as u64).bytes(MIB);
        let mut file = must(File::create_new(&path), "creating a file");
        must(file.write_all(&data), "writing it");
        must(file.sync_all(), "syncing it");
        let back = must(fs::read(&path), "reading it back");
        if back != data {
            fail(format!("file {round} reads back otherwise than written"));
        }
        must(fs::remove_file(&path), "removing it");
        round += 1;
        done.fetch_add(1, Ordering::Relaxed);
    }
}

/// Works on files until it ends for the lack of memory, before anyone else.
fn volunteer(number: usize) -> ! {
    must(
        fs::write("/proc/self/oom_score_adj", "1000"),
        "offering to end",
    );
    work(number, &AtomicUsize::new(0), &AtomicBool::new(false));
    fail("nobody asked a volunteer to stop")
}

fn start(role: &str) -> Child {
    let me = must(std::env::current_exe(), "finding this program");
    must(Command::new(me).arg(role).spawn(), "starting a program")
}

/// Starts the volunteers, and returns them once they work.
fn volunteers() -> Vec<(PathBuf, Child)> {
    let numbers = WORKERS..WORKERS + VOLUNTEERS;
    let started: Vec<(PathBuf, Child)> = numbers
        .map(|number| (path_of(number), start(&number.to_string())))
        .collect();
    for (path, _) in &started {
        while !path.exists() {
            thread::sleep(Duration::from_millis(1));
        }
    }
    started
}

fn end_by_kill(child: &mut Child, who: &str) {
    let status = must(child.wait(), "waiting for a program");
    if status.signal() != Some(SIGKILL) {
        fail(format!("{who} ended with {status}"));
    }
}

fn main() {
    if let Some(role) = std::env::args().nth(1) {
        match role.parse() {
            _ if role == NOTHING => return,
            Ok(number) => volunteer(number),
            Err(_) => hog(&role),
        }
    }
    let before = meminfo("MemFree");
    let done = [const { AtomicUsize::new(0) }; WORKERS];
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let stop = &stop;
        for (number, done) in done.iter().enumerate() {
            scope.spawn(move || work(number, done, stop));
        }
        for how in HOGS {
            let volunteers = volunteers();
            let began = Instant::now();
            let mut hog = start(how);
            let mut started = 0;
            while how == "messages" && must(hog.try_wait(), "waiting for a program").is_none() {
                let ended = must(start(NOTHING).wait(), "waiting for a program");
                if !ended.success() {
                    fail(format!("a program beside {how} ended with {ended}"));
                }
                started += 1;
            }
            end_by_kill(&mut hog, &format!("the one that takes it by {how}"));
            for (path, mut volunteer) in volunteers {
                end_by_kill(&mut volunteer, "a volunteer");
                let _ = fs::remove_file(path);
            }
            let took = began.elapsed().as_millis();
            println!("{how}: ended after {took} ms, {started} programs ran beside it");
            let reached = done.each_ref().map(|done| done.load(Ordering::Relaxed));
            let deadline = Instant::now() + Duration::from_secs(5);
            while done
                .iter()
                .zip(reached)
                .any(|(done, reached)| done.load(Ordering::Relaxed) < reached + ROUNDS)
            {
                if Instant::now() > deadline {
                    fail(format!("the files stand still after {how}"));
                }
                thread::sleep(Duration::from_millis(1));
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    let after = meminfo("MemFree");
    if after + 32 * MIB < before {
        fail(format!("{before} bytes were free, and {after} are"));
    }
}
