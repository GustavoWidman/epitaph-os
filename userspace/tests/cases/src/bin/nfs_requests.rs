//! What a client asks an NFS server, and how often: a file that nobody has read
//! takes three requests from its name to its end. The server is Linux on a machine
//! beside, and something between the two loses its answers or has it fail in the
//! middle of a request.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::namespaces::{must, umount, MS_RDONLY};
use cases::nfs_beside::{
    mount, numbers, serve, serves, try_mount, try_mount_of, Beside, AT, SERVER,
};
use cases::nfs_between::{Between, Kind, Spoiled};
use cases::turns::is_epitaph;

const O_DIRECT: i32 = if cfg!(target_arch = "x86_64") {
    0o40000
} else {
    0o200000
};
const PAGE: usize = 4096;
/// The files of one directory, and what each has.
const FILES: usize = 200;
const THREADS: usize = 64;
/// What the kernel reads with the request that opens a file, at most.
const SMALL: usize = 16 << 10;
/// Numbers of operations.
const CLOSE: usize = 4;
const READ: usize = 25;
const WRITE: usize = 38;
const READ_PLUS: usize = 68;
/// How long anything may take that needs no more than a few answers.
const SOON: Duration = Duration::from_secs(5);
/// So long the attributes of a file hold with `actimeo=1`.
const AGE: Duration = Duration::from_millis(1200);
/// Longer than a request takes to the server.
const WHILE: Duration = Duration::from_millis(300);

fn main() {
    if serves() {
        return serve();
    }
    // A program of its own, which can be killed.
    if let Some(path) = env::args().nth(1) {
        drop(fs::read(path));
        return;
    }
    let mut beside = Beside::find();
    // The shell fills the files itself: hundreds of programs would take longer
    // than the test where the CPUs are emulated.
    beside.order(
        "mkdir alone crowd past whole sizes dir; i=0
         while [ $i -lt 200 ]; do
             printf %04096d 0 > alone/$i; printf %04096d 0 > crowd/$i; i=$((i+1)); done
         for i in 0 1 2 3 4 5 6 7 8 9; do
             printf %016384d 0 > past/$i; printf %016384d 0 > whole/$i; done
         for name in rights reading lost killed; do echo $name > $name; done",
    );
    must(fs::create_dir_all(AT), AT);
    // Nothing that is known gets old while a slow machine counts.
    mount("/", "vers=4.2,actimeo=600");
    alone(&mut beside);
    crowd(&mut beside);
    past(&mut beside);
    sizes(&mut beside);
    must(umount(AT, 0), "umount");
    must(try_mount("/", "vers=4.2", 0), "mount");
    changed_names(&mut beside);
    a_page_each(&mut beside);
    must(umount(AT, 0), "umount");
    let between = Between::start(&format!("{SERVER}:2049"));
    news(&mut beside, &between);
    spoiled(&between);
    lost(&mut beside, &between);
}

fn mount_by(between: &Between, path: &str, options: &str) {
    let options = format!("vers=4.2,{options},port={}", between.port);
    let mounted = try_mount_of(("127.0.0.1", path), AT, &options, MS_RDONLY);
    must(mounted, "mount");
}

fn at(name: &str) -> String {
    format!("{AT}/{name}")
}

fn read(name: &str) -> Vec<u8> {
    must(fs::read(at(name)), name)
}

fn look(name: &str) {
    must(fs::metadata(at(name)), name);
}

/// Waits until `is_so`.
fn soon(what: &str, mut is_so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_so() {
        if start.elapsed() > SOON {
            fail(format!("not within {SOON:?}: {what}"));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// How many requests the server had, and how often it did each operation.
struct Counts {
    requests: u64,
    done: Vec<u64>,
}

impl Counts {
    fn now(beside: &mut Beside) -> Counts {
        let text = beside.order("grep -E '^proc4(ops)? ' /proc/net/rpc/nfsd");
        let mut lines = text.lines().map(|line| {
            let words = line.split_whitespace().skip(2);
            words.map(|word| must(word.parse(), line)).collect()
        });
        let mut line = || -> Vec<u64> { lines.next().unwrap_or_else(|| fail("no counts")) };
        Counts {
            requests: line()[1],
            done: line(),
        }
    }

    /// Those since then, once the server heard that `files` were closed.
    fn since(self, beside: &mut Beside, files: usize) -> Counts {
        let mut now = Counts::now(beside);
        soon("the server hears of each close", || {
            now = Counts::now(beside);
            now.done[CLOSE] - self.done[CLOSE] >= files as u64
        });
        let done = now.done.iter().zip(&self.done);
        Counts {
            requests: now.requests - self.requests,
            done: done.map(|(now, before)| now - before).collect(),
        }
    }

    /// Whether there were `each` requests for a file, and two at most with which
    /// each of `threads` looked at the directory.
    fn check(&self, what: &str, files: usize, each: usize, threads: usize) {
        println!("{what}: {} requests for {files} files", self.requests);
        // The client may ask something for itself meanwhile.
        let most = files * each + 2 * threads + files / 20 + 5;
        assert!(self.requests <= most as u64, "{what}: more than {most}");
    }
}

/// One file after the other.
fn alone(beside: &mut Beside) {
    look("alone");
    let before = Counts::now(beside);
    for file in 0..FILES {
        assert_eq!(read(&format!("alone/{file}")).len(), PAGE);
    }
    before
        .since(beside, FILES)
        .check("nothing known", FILES, 3, 1);
    let before = Counts::now(beside);
    for file in 0..FILES {
        assert_eq!(read(&format!("alone/{file}")).len(), PAGE);
    }
    before.since(beside, FILES).check("once more", FILES, 2, 1);
    let before = Counts::now(beside);
    for file in 0..10 {
        assert_eq!(read(&format!("whole/{file}")).len(), SMALL);
    }
    before.since(beside, 10).check("several pages", 10, 3, 1);
}

/// A program that writes a page at a time, and more than a server may owe, costs
/// far fewer requests than pages.
fn a_page_each(beside: &mut Beside) {
    const LINES: usize = 1_000_000;
    let text = numbers(LINES);
    let pages = text.len().div_ceil(PAGE);
    let before = Counts::now(beside);
    let mut file = must(File::create(at("pages")), "create");
    for page in text.chunks(PAGE) {
        must(file.write_all(page), "a write");
    }
    must(file.sync_all(), "fsync");
    drop(file);
    let writes = before.since(beside, 1).done[WRITE];
    println!("{writes} requests for {pages} pages");
    assert!(writes <= pages as u64 / 8, "{writes} for {pages} pages");
    beside.has_numbers("pages", LINES);
}

/// Changes of names in one directory. The kernel looks for the new name first,
/// which Linux leaves to the server, and what a user may do there is the same
/// after a change of its own.
fn changed_names(beside: &mut Beside) {
    must(fs::create_dir(at("changed")), "mkdir");
    let name = |what: &str, turn: usize| at(&format!("changed/{what}_{turn}"));
    let before = Counts::now(beside);
    for turn in 0..FILES {
        must(fs::create_dir(name("new", turn)), "mkdir");
    }
    before.since(beside, 0).check("mkdir", FILES, 2, 1);
    let before = Counts::now(beside);
    for turn in 0..FILES {
        must(fs::rename(name("new", turn), name("old", turn)), "rename");
    }
    before.since(beside, 0).check("rename", FILES, 2, 1);
    let before = Counts::now(beside);
    for turn in 0..FILES {
        must(fs::remove_dir(name("old", turn)), "rmdir");
    }
    before.since(beside, 0).check("rmdir", FILES, 1, 1);
}

/// Many at once, all in a directory that nobody has seen.
fn crowd(beside: &mut Beside) {
    let before = Counts::now(beside);
    let next = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| loop {
                let file = next.fetch_add(1, Ordering::Relaxed);
                if file >= FILES {
                    break;
                }
                assert_eq!(read(&format!("crowd/{file}")).len(), PAGE);
            });
        }
    });
    let seen = before.since(beside, FILES);
    if is_epitaph() {
        seen.check("64 threads", FILES, 3, THREADS);
    } else {
        println!("64 threads: {} requests", seen.requests);
    }
}

/// Reads past the memory get nothing from it, so nothing is read ahead of them.
fn past(beside: &mut Beside) {
    let before = Counts::now(beside);
    let mut buffer = vec![1; 2 * PAGE];
    let start = buffer.as_ptr().align_offset(PAGE);
    let buffer = &mut buffer[start..start + PAGE];
    for file in 0..10 {
        let mut options = OpenOptions::new();
        let options = options.read(true).custom_flags(O_DIRECT);
        let file = must(options.open(at(&format!("past/{file}"))), "O_DIRECT");
        assert_eq!(must(file.read_at(buffer, 0), "a direct read"), PAGE);
    }
    let seen = before.since(beside, 10);
    let reads = seen.done[READ] + seen.done.get(READ_PLUS).unwrap_or(&0);
    assert_eq!(reads, 10, "reads past the memory");
}

/// The size that is known is that from before.
fn sizes(beside: &mut Beside) {
    const SIZES: [(usize, usize); 9] = [
        (0, 100),
        (100, 0),
        (4096, 10),
        (10, 4096),
        (10, 9000),
        (9000, 10),
        (4096, 4096),
        (16384, 20000),
        (20000, 16384),
    ];
    let write = |beside: &mut Beside, letter: char, sizes: &dyn Fn((usize, usize)) -> usize| {
        let lines = SIZES.iter().enumerate().map(|(file, &both)| {
            let size = sizes(both);
            format!("head -c {size} /dev/zero | tr '\\0' {letter} > sizes/{file};")
        });
        beside.order(&lines.collect::<String>());
    };
    write(beside, 'a', &|(old, _)| old);
    for (file, (old, _)) in SIZES.iter().enumerate() {
        let known = must(fs::metadata(at(&format!("sizes/{file}"))), "sizes");
        assert_eq!(known.len(), *old as u64);
    }
    write(beside, 'b', &|(_, new)| new);
    for (file, (old, new)) in SIZES.iter().enumerate() {
        let is = read(&format!("sizes/{file}"));
        let is_new = is.len() == *new && is.iter().all(|&byte| byte == b'b');
        assert!(is_new, "{old} bytes that became {new}: {}", is.len());
    }
}

/// Who opens something does not wait for a question that the server answered
/// before the change that somebody else has made by now.
fn news(beside: &mut Beside, between: &Between) {
    beside.order("echo old > dir/file");
    mount_by(between, "/dir", "actimeo=1");
    assert_eq!(read("file"), b"old\n");
    // Linux does not ask for the attributes of the directory here.
    if is_epitaph() {
        new_name(beside, between);
    }
    new_contents(beside, between);
    must(umount(AT, 0), "umount");
}

fn new_name(beside: &mut Beside, between: &Between) {
    thread::sleep(AGE);
    between.hold(Kind::Attributes);
    thread::scope(|scope| {
        scope.spawn(|| look(""));
        between.wait_held();
        thread::sleep(WHILE);
        beside.order("echo new > dir/new");
        let entries = must(fs::read_dir(AT), AT).count();
        assert_eq!(entries, 2, "a new name is not listed");
        between.release();
    });
}

fn new_contents(beside: &mut Beside, between: &Between) {
    let mut file = must(File::open(at("file")), "file");
    thread::sleep(AGE);
    // Names are found by what is known of the directory.
    look("");
    between.hold(Kind::Attributes);
    thread::scope(|scope| {
        // Whoever has the file open asks how it is before it reads.
        let reader = scope.spawn(|| {
            let mut text = String::new();
            must(file.read_to_string(&mut text), "file");
            text
        });
        between.wait_held();
        thread::sleep(WHILE);
        beside.order("echo other > dir/file");
        assert_eq!(read("file"), b"other\n", "what somebody else wrote");
        between.release();
        let text = reader.join().unwrap();
        assert!(["old\n", "other\n"].contains(&&*text), "{text:?}");
    });
}

fn reader(name: &str) -> std::process::Child {
    // A program with many tests in it knows by its name which one it is.
    let own = env::args_os().next().unwrap();
    let mut program = Command::new("/proc/self/exe");
    program.arg0(own).arg(at(name));
    must(program.spawn(), "a program of its own")
}

/// What the server does not do along with something else is asked for alone.
fn spoiled(between: &Between) {
    mount_by(between, "/", "hard");
    for (what, name) in [(Spoiled::Rights, "rights"), (Spoiled::Reading, "reading")] {
        between.spoil(what);
        let text = String::from_utf8_lossy(&read(name)).into_owned();
        assert_eq!(text.trim_end(), name, "without {what:?}");
        let has_spoiled = between.has_spoiled();
        assert!(has_spoiled || !is_epitaph(), "no request had {what:?}");
    }
    must(umount(AT, 0), "umount");
}

/// The connection ends before the answer to an open comes. The server has the
/// file open once then, and not at all after it was closed or the one who opened
/// it was killed.
fn lost(beside: &mut Beside, between: &Between) {
    mount_by(between, "/", "hard");
    look("lost");
    between.hold(Kind::Open);
    thread::scope(|scope| {
        let opened = scope.spawn(|| must(File::open(at("lost")), "lost"));
        between.wait_held();
        thread::sleep(WHILE);
        assert_eq!(beside.order("opened"), "lost 1\n");
        between.cut();
        let mut file = opened.join().unwrap();
        assert_eq!(beside.order("opened"), "lost 1\n", "after a second try");
        let mut text = String::new();
        must(file.read_to_string(&mut text), "lost");
        assert_eq!(text, "lost\n");
    });
    soon("the file is closed", || beside.order("opened").is_empty());
    between.hold(Kind::Open);
    let mut child = reader("killed");
    between.wait_held();
    thread::sleep(WHILE);
    assert_eq!(beside.order("opened"), "killed 1\n");
    must(child.kill(), "kill");
    must(child.wait(), "the end of the killed one");
    between.cut();
    soon("what the killed one opened is closed", || {
        beside.order("opened").is_empty()
    });
    must(umount(AT, 0), "umount");
}
