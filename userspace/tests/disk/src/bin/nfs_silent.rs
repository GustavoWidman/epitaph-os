//! An NFS server that says nothing for a while holds up those who use its files
//! and nobody else: with a program that has written as much there as it may,
//! others write to a disk and to a tmpfs and find memory as fast as before. The
//! server is Linux on a machine beside.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::namespaces::{must, umount};
use cases::nfs_beside::{serve, serves, try_mount, Beside, AT};
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;
use cases::{fail, skip};

const MIB: usize = 1 << 20;
/// How much is written to the disk and to the tmpfs.
const SIZE: usize = 24 * MIB;
/// The size of the file that is in memory when a program needs that.
const CACHED: usize = 48 * MIB;
/// How long the writer may take until it waits, and is seen to.
const FILLING: Duration = Duration::from_secs(6);
/// Once the server has said nothing for a second, `MemAvailable` leaves out what
/// waits for it, which a program that needs memory goes by.
const STUCK: Duration = Duration::from_millis(1500);
/// How much longer than before everything may take, which a server that has to
/// be waited for would be far beyond.
const SPARE: Duration = Duration::from_secs(2);

fn main() {
    if serves() {
        return serve();
    }
    if !is_epitaph() {
        skip("Linux keeps so much for the server that it ends a program that needs memory");
    }
    let mut beside = Beside::find();
    must(fs::create_dir_all(AT), AT);
    must(try_mount("/", "vers=4.2", 0), "mount");
    let before = work();
    let written = AtomicU64::new(0);
    let file = must(File::create(format!("{AT}/much")), "create");
    // As long as all may take that goes on meanwhile.
    let most = |before: Duration| 2 * before + SPARE;
    let all: Duration = before.iter().map(|&(_, took)| most(took)).sum();
    let silence = Duration::from_secs((FILLING + all).as_secs() + 1);
    beside.order(&format!("silent {}", silence.as_secs()));
    thread::sleep(Duration::from_millis(500));
    let start = Instant::now();
    let is_back = || start.elapsed() > silence;
    let pages = thread::scope(|scope| {
        let writer = scope.spawn(|| write_on(&file, &written, is_back));
        until_stuck(&written);
        let owed = written.load(Ordering::Relaxed);
        println!("{owed} pages written until the writer waits");
        let during = work();
        assert!(!is_back(), "the server is back too early: {during:?}");
        assert_eq!(written.load(Ordering::Relaxed), owed, "the writer went on");
        for ((what, before), (_, during)) in before.iter().zip(&during) {
            println!("{what}: {before:?}, with a server that is silent {during:?}");
            if *during > most(*before) {
                fail(format!("{what} took {during:?} instead of {before:?}"));
            }
        }
        writer.join().unwrap_or_else(|_| fail("the writer failed"))
    });
    must(file.sync_all(), "fsync");
    drop(file);
    let size = beside.order("stat -c %s much; tr -d w < much");
    assert_eq!(size, format!("{}\n", pages * 4096));
    must(umount(AT, 0), "umount");
}

/// Writes pages until `is_enough`, and returns how many.
fn write_on(file: &File, written: &AtomicU64, is_enough: impl Fn() -> bool) -> u64 {
    loop {
        let count = written.load(Ordering::Relaxed);
        if is_enough() {
            return count;
        }
        must(file.write_all_at(&[b'w'; 4096], count * 4096), "write");
        written.store(count + 1, Ordering::Relaxed);
    }
}

/// Waits until the writer has not gone on for [`STUCK`].
fn until_stuck(written: &AtomicU64) {
    let start = Instant::now();
    loop {
        let before = written.load(Ordering::Relaxed);
        thread::sleep(STUCK);
        if before > 0 && written.load(Ordering::Relaxed) == before {
            return;
        }
        if start.elapsed() > FILLING {
            fail("the writer never waits");
        }
    }
}

/// What others do, and how long it took.
fn work() -> [(&'static str, Duration); 3] {
    [
        ("a file on the disk", timed(|| write("/nfs_silent"))),
        ("a file in memory", timed(|| write("/tmp/nfs_silent"))),
        ("a program that needs memory", timed(use_memory)),
    ]
}

fn timed(work: impl FnOnce()) -> Duration {
    let start = Instant::now();
    work();
    start.elapsed()
}

fn write(path: &str) {
    let mut file = must(File::create(path), path);
    let piece = vec![7; MIB];
    for _ in 0..SIZE / MIB {
        must(file.write_all(&piece), "write");
    }
    must(file.sync_all(), "fsync");
    must(fs::remove_file(path), "unlink");
}

/// How many bytes `/proc/meminfo` has in the line `name`.
fn memory(name: &str) -> usize {
    let lines = must(fs::read_to_string("/proc/meminfo"), "/proc/meminfo");
    let line = lines.lines().find_map(|line| line.strip_prefix(name));
    let kib = line.and_then(|line| line.split_whitespace().next()?.parse::<usize>().ok());
    kib.unwrap_or_else(|| fail(format!("no {name} in /proc/meminfo"))) << 10
}

/// A program takes all that is free and half of what files have in memory.
fn use_memory() {
    let cached = "/nfs_silent_cached";
    must(fs::write(cached, vec![1; CACHED]), cached);
    must(must(File::open(cached), cached).sync_all(), "fsync");
    let (free, available) = (memory("MemFree:"), memory("MemAvailable:"));
    let wanted = free + available.saturating_sub(free) / 2;
    const PROT_READ_WRITE: u64 = 3;
    const MAP_PRIVATE_ANONYMOUS: u64 = 0x22;
    let (len, none) = (wanted as u64, u64::MAX);
    let args = [0, len, PROT_READ_WRITE, MAP_PRIVATE_ANONYMOUS, none, 0];
    let start = must(call(Sys::mmap, args), "mmap");
    for offset in (0..wanted).step_by(4096) {
        // SAFETY: the kernel mapped so many bytes there.
        unsafe { (start as *mut u8).add(offset).write_volatile(1) };
    }
    must(call(Sys::munmap, [start, len]), "munmap");
    must(fs::remove_file(cached), "unlink");
}
