//! Programs change the files of a server in every way, each change once: the
//! server gets it once, and nobody sees an error. Nobody gets a signal, so the
//! server hears of no interrupt. With `--rests` all programs come to rest
//! meanwhile, over and over, the server among them, while some are in the middle
//! of a call.
//!
//! A second server waits for a program that uses the files of the first one.
//! Both go on before a rest, and none of them takes long.
//!
//! Others come and go, so that a rest may begin while there is none, and then
//! find the first request of a new one.
//!
//! One never answers. Programs do not rest then, and the kernel's log
//! names that server. Whoever waits meanwhile can be killed.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::expect;
use cases::kernel_log::KernelLog;
use cases::memory::{Region, MAP_SHARED, PROT_RW};
use cases::namespaces::{inside, must, umount};
use cases::served::{self, mount, open_device, Answer, Hook, Setup, S_IFREG};
use cases::supervise::{close, end_with_parent, put_down, shared, until};
use cases::sys;
use fuse::proto::{flags, fopen, Opcode};

const HERE: &str = "/tmp/fuse_rests";
const BEHIND: &str = "/tmp/fuse_rests_behind";
const WRITERS: usize = 3;
const ROUNDS: usize = 40;
/// How much a call writes, which takes the server several requests.
const LARGE: usize = 300 << 10;
/// How the kernel's log names a server that owes an answer.
const NAMED: &str = " fuse_rests has yet to answer READ";
/// How many programs are killed that use a server which owes an answer.
const KILLED: usize = 3;
/// How often one server asks the other for something, and how long that may
/// take. A rest waits for less than that before it lets a circle go on.
const ASKED: usize = 20;
const PATIENCE: Duration = Duration::from_millis(1500);
/// After how long all are asked to rest again that went on from a rest.
const BEGUN: Duration = Duration::from_millis(100);
/// For how long servers come and go.
const COME: Duration = Duration::from_secs(1);

fn setup(more: u64) -> Setup {
    let mut setup = Setup::default();
    setup.flags |= more;
    setup
}

/// Makes, writes, renames and removes files, each of which fails if it happens
/// twice.
fn change(number: usize) {
    let name = |what: &str| format!("{HERE}/{what}{number}");
    let (dir, file, other) = (name("dir"), name("file"), name("other"));
    let large = vec![number as u8 + 1; LARGE];
    for round in 0..ROUNDS {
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
        let map = Region::map(1, PROT_RW, MAP_SHARED, open.as_raw_fd());
        let map = must(map, "mmap");
        map.set(0, round as u8);
        must(open.sync_all(), "fsync");
        drop(map);
        must(fs::rename(&file, &other), "rename");
        let mut wanted = [&large[..], &b"end".repeat(4)].concat();
        wanted[0] = round as u8;
        expect(must(fs::read(&other), "read") == wanted, true, "the file");
        let mut last = [0; 3];
        must(open.read_exact_at(&mut last, LARGE as u64), "pread");
        must(fs::remove_file(&other), "unlink");
        must(fs::remove_dir(&dir), "rmdir");
    }
}

fn changes(more: u64) {
    // How many requests of each kind came.
    let counts = shared::<64>();
    let count = |op: Opcode| counts[op as usize].load(Ordering::Relaxed);
    let hook: Hook = Box::new(move |request, _| {
        counts[request.header.opcode as usize].fetch_add(1, Ordering::Relaxed);
        // It is slow now and then, so that others are in the middle of a call.
        if request.header.unique % 64 == 0 {
            sleep(Duration::from_millis(3));
        }
        None
    });
    let server = served::spawn(HERE, setup(more), |_| {}, hook);
    let start = |number| {
        sys::spawn(move || {
            change(number);
            0
        })
    };
    let writers: Vec<_> = (0..WRITERS).map(start).collect();
    for writer in writers {
        expect(sys::exit_code(sys::wait(writer)), Some(0), "a writer");
    }
    must(umount(HERE, 0), "umount");
    expect(sys::exit_code(sys::wait(server)), Some(0), "the server");
    let all = (WRITERS * ROUNDS) as u64;
    for op in [Opcode::Mkdir, Opcode::Create, Opcode::Unlink, Opcode::Rmdir] {
        expect(count(op), all, &op.name());
    }
    let renames = count(Opcode::Rename) + count(Opcode::Rename2);
    expect(renames, all, "RENAME");
    expect(count(Opcode::Interrupt), 0, "INTERRUPT");
}

/// Reads a file of the first server for whoever asks, until nobody does.
fn helper(mut asked: UnixStream) -> i32 {
    let mut byte = [0];
    while asked.read(&mut byte).is_ok_and(|len| len == 1) {
        let text = must(fs::read(format!("{BEHIND}/file")), "the helper's read");
        expect(text, b"text".to_vec(), "what the helper reads");
        must(asked.write_all(&byte), "the helper's answer");
    }
    0
}

fn circle() {
    let behind = served::spawn(
        BEHIND,
        setup(0),
        |tree| {
            tree.put("file", S_IFREG | 0o644, b"text");
        },
        served::honest(),
    );
    let (mut asks, asked) = must(UnixStream::pair(), "a pair of sockets");
    let other_end = asks.as_raw_fd();
    let reads = sys::spawn(move || {
        // It hears of the end only once nobody has that open.
        close(other_end);
        helper(asked)
    });
    let hook: Hook = Box::new(move |request, _| {
        if request.is(Opcode::Write) {
            let mut byte = [1];
            must(asks.write_all(&byte), "a question");
            must(asks.read_exact(&mut byte), "an answer");
        }
        None
    });
    let fill = |tree: &mut served::Tree| {
        tree.put("file", S_IFREG | 0o644, b"");
    };
    let server = served::spawn(HERE, setup(0), fill, hook);
    let path = format!("{HERE}/file");
    let file = must(OpenOptions::new().write(true).open(path), "open");
    let mut longest = Duration::ZERO;
    for _ in 0..ASKED {
        let start = Instant::now();
        must((&file).write_all(b"x"), "a write that needs the helper");
        longest = longest.max(start.elapsed());
    }
    if longest > PATIENCE {
        fail(format!(
            "a server that needs another program took {longest:?}"
        ));
    }
    drop(file);
    must(umount(HERE, 0), "umount");
    expect(sys::exit_code(sys::wait(server)), Some(0), "the server");
    expect(sys::exit_code(sys::wait(reads)), Some(0), "the helper");
    must(umount(BEHIND, 0), "umount");
    expect(
        sys::exit_code(sys::wait(behind)),
        Some(0),
        "the other server",
    );
}

/// Mounts one filesystem after another, each of which asks its server for
/// something at once. None is there for longer than until the server closes the
/// device.
fn come_and_go() {
    must(fs::create_dir_all(HERE), HERE);
    let start = Instant::now();
    while start.elapsed() < COME {
        let device = open_device();
        must(mount(&device, HERE, &setup(0)), "a mount");
        drop(device);
        must(umount(HERE, 0), "umount");
    }
}

/// Whether all programs come to rest over and over.
fn are_there_rests() -> bool {
    let options = must(fs::read_to_string("/proc/cmdline"), "/proc/cmdline");
    options
        .split(' ')
        .any(|it| it.trim() == "epitaph.handover=rest")
}

fn silent() {
    let setup = Setup {
        open_flags: fopen::DIRECT_IO,
        ..Setup::default()
    };
    let hook: Hook = Box::new(|request, _| request.is(Opcode::Read).then_some(Answer::None));
    let fill = |tree: &mut served::Tree| {
        tree.put("file", S_IFREG | 0o644, b"text");
    };
    let server = served::spawn(HERE, setup, fill, hook);
    let path = format!("{HERE}/file");
    let mut log = KernelLog::from_now();
    let reader = sys::spawn(|| i32::from(fs::read(&path).is_err()));
    if are_there_rests() {
        until("a line about the server", || {
            log.by_ref().any(|line| line.ends_with(NAMED))
        });
    }
    for _ in 0..KILLED {
        // It asks for what the server does answer.
        let other = sys::spawn(|| {
            end_with_parent();
            loop {
                must(fs::metadata(&path), "stat");
            }
        });
        // The next rest begins in less, and has it wait for that.
        sleep(BEGUN);
        let start = Instant::now();
        put_down(other);
        let took = start.elapsed();
        if took > PATIENCE {
            fail(format!("a program took {took:?} to end"));
        }
    }
    // Linux has the reader wait for as long as the server is there.
    put_down(server);
    put_down(reader);
    must(umount(HERE, 0), "umount");
}

fn main() {
    inside(0, || {
        changes(0);
        changes(flags::WRITEBACK_CACHE);
        circle();
        come_and_go();
        silent();
    });
}
