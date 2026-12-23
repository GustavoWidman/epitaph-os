//! `sync_file_range`: what it writes and what it waits for. A write that nobody
//! waits for goes on by itself, one that is waited for is over then, and blocks
//! far apart do not take along what lies between them.

use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, CWD, EBADF, EINVAL, ESPIPE};
use cases::turns::is_epitaph;

const WAIT_BEFORE: u64 = 1;
const WRITE: u64 = 2;
const WAIT_AFTER: u64 = 4;
const O_PATH: u64 = 0o1000_0000;

const DIR: &str = "/range-writeback";
const PAGE: u64 = 4096;
const MIB: u64 = 1 << 20;
/// The file with blocks far apart, of which one in eight is asked for.
const SPREAD: u64 = 32 * MIB;
const BLOCK: u64 = 2 * PAGE;
const EACH: u64 = 8 * BLOCK;
/// The flusher may write everything at any time.
const TRIES: usize = 10;
const ROUNDS: usize = 150;

fn range(file: &File, start: u64, len: u64, flags: u64) -> Result<u64, i32> {
    let args = [file.as_raw_fd() as u64, start, len, flags];
    call(Sys::sync_file_range, args)
}

fn ask(file: &File, start: u64, len: u64, flags: u64) {
    must(range(file, start, len, flags), "sync_file_range");
}

/// The pages of a range that are not on the disk.
fn unwritten(file: &File, start: u64, len: u64) -> u64 {
    let range = [start, len];
    let mut stat = [0u64; 5];
    let fd = file.as_raw_fd() as u64;
    let args = [fd, range.as_ptr() as u64, stat.as_mut_ptr() as u64, 0];
    must(call(Sys::cachestat, args), "cachestat");
    stat[1] + stat[2]
}

fn create(name: &str) -> File {
    let mut options = File::options();
    options.read(true).write(true).create_new(true);
    must(options.open(format!("{DIR}/{name}")), "create")
}

fn arguments() {
    let file = create("arguments");
    must(file.write_all_at(&[1; 100], 0), "write");
    let last = i64::MAX as u64;
    for (start, len, flags, what) in [
        (0, 0, 8, "an unknown flag"),
        (-1i64 as u64, 1, WRITE, "a negative offset"),
        (0, -1i64 as u64, WRITE, "a negative length"),
        (last, 1, WRITE, "an end past the last offset"),
    ] {
        expect(range(&file, start, len, flags), Err(EINVAL), what);
    }
    expect(range(&file, last, 0, WRITE), Ok(0), "the last offset");
    expect(range(&file, 0, 0, 0), Ok(0), "no flag");
    let (_reader, writer) = must(io::pipe(), "pipe");
    let writer = File::from(std::os::fd::OwnedFd::from(writer));
    expect(range(&writer, 0, 0, WRITE), Err(ESPIPE), "a pipe");
    // The standard library leaves `O_PATH` out of its flags with some C libraries.
    let path = text(DIR);
    let path = must(call(Sys::openat, [CWD, at(&path), O_PATH, 0]), "O_PATH");
    let args = [path, 0, 0, WRITE];
    expect(call(Sys::sync_file_range, args), Err(EBADF), "O_PATH");
    must(call(Sys::close, [path]), "close");
    let dir = must(File::open(DIR), "open");
    let all = WAIT_BEFORE | WRITE | WAIT_AFTER;
    expect(range(&dir, 0, 0, all), Ok(0), "a directory");
}

/// A write goes on by itself, up to the end of the file for a length of 0.
fn goes_on() {
    let file = create("goes-on");
    for len in [MIB, 0] {
        must(file.write_all_at(&vec![2; MIB as usize], 0), "write");
        ask(&file, 0, len, WRITE);
        let start = Instant::now();
        while unwritten(&file, 0, 0) > 0 {
            // Well before the flusher comes on Linux.
            if start.elapsed() > Duration::from_secs(4) {
                fail("what was asked for is not written");
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}

/// What was written before a call and not asked for by it is there for the
/// next one, and so is what is written over again.
fn asks_again(strict: bool) {
    let file = create("asks-again");
    for round in 0..4 {
        must(
            file.write_all_at(&vec![round; 4 * MIB as usize], 0),
            "write",
        );
        ask(&file, 0, MIB, WRITE);
        ask(&file, 2 * MIB, MIB, WRITE);
        must(file.write_all_at(&[round; 8192], PAGE), "write");
        ask(&file, 0, 0, WRITE);
        ask(&file, 0, 0, WAIT_AFTER);
        // Linux skips a page that is on its way when it is written again.
        let left = unwritten(&file, 0, 0);
        if strict {
            expect(left, 0, "pages left after a second call");
        }
    }
}

/// Blocks far apart, each asked for by itself.
fn far_apart(strict: bool) {
    let file = create("far-apart");
    let data = vec![3; SPREAD as usize];
    must(file.write_all_at(&data, 0), "write");
    must(file.sync_all(), "fsync");
    let asked = SPREAD / EACH * BLOCK / PAGE;
    for _ in 0..TRIES {
        must(file.write_all_at(&data, 0), "write");
        let before = unwritten(&file, 0, 0);
        for start in (0..SPREAD).step_by(EACH as usize) {
            ask(&file, start, BLOCK, WRITE);
        }
        ask(&file, 0, 0, WAIT_AFTER);
        for start in (0..SPREAD).step_by(EACH as usize) {
            expect(unwritten(&file, start, BLOCK), 0, "a block asked for");
        }
        let left = unwritten(&file, 0, 0);
        println!("{before} pages unwritten, {asked} asked for, {left} left");
        // Linux writes all of the pages that it holds as one.
        if !strict || before == SPREAD / PAGE && left == before - asked {
            return;
        }
    }
    fail("others were written with the blocks asked for each time");
}

/// Whoever waits finds the pages written, whether the thread that writes them
/// has begun or not, and beside others who ask for the same file and sync it.
fn waits(strict: bool) {
    let shared = create("shared");
    must(shared.set_len(16 * MIB), "ftruncate");
    thread::scope(|scope| {
        let writers: Vec<_> = (0..4)
            .map(|thread| {
                let shared = &shared;
                scope.spawn(move || {
                    let own = create(&format!("own-{thread}"));
                    let start = thread * 4 * MIB;
                    for round in 0..ROUNDS {
                        for (file, start) in [(&own, 0), (shared, start)] {
                            let pages = 1 + round as u64 % 40;
                            let data = vec![round as u8; (pages * PAGE) as usize];
                            must(file.write_all_at(&data, start), "write");
                            ask(file, start, pages * PAGE, WRITE);
                            let wait = [WAIT_BEFORE, WAIT_AFTER][round % 2];
                            ask(file, start, pages * PAGE, wait);
                            let left = unwritten(file, start, pages * PAGE);
                            expect(left, 0, "pages left after the wait");
                        }
                    }
                })
            })
            .collect();
        // Linux skips what another writeback has when it is not to wait.
        while strict && !writers.iter().all(|writer| writer.is_finished()) {
            must(shared.sync_data(), "fdatasync");
            ask(&shared, 0, 0, WRITE);
        }
    });
}

/// One who asks without end does not keep others from the disk.
fn takes_turns() {
    let (greedy, other) = (create("greedy"), create("other"));
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            let data = vec![4; MIB as usize];
            for at in (0..64).cycle() {
                if over.load(Ordering::Relaxed) {
                    break;
                }
                must(greedy.write_all_at(&data, at * MIB), "write");
                ask(&greedy, at * MIB, MIB, WRITE);
            }
        });
        let mut slowest = Duration::ZERO;
        for round in 0..12 {
            must(other.write_all_at(&[5; 8192], round * 8192), "write");
            let start = Instant::now();
            ask(&other, round * 8192, 8192, WRITE);
            while unwritten(&other, round * 8192, 8192) > 0 {
                if start.elapsed() > Duration::from_secs(20) {
                    over.store(true, Ordering::Relaxed);
                    fail("another file waits for one who asks without end");
                }
                thread::sleep(Duration::from_micros(100));
            }
            slowest = slowest.max(start.elapsed());
        }
        over.store(true, Ordering::Relaxed);
        println!("beside one who asks without end: {slowest:?} at most");
    });
}

fn main() {
    let _ = fs::remove_dir_all(DIR);
    must(fs::create_dir(DIR), "mkdir");
    let strict = is_epitaph();
    arguments();
    goes_on();
    asks_again(strict);
    // Cairn writes whole files back.
    far_apart(strict && !disk::is_on_cairn());
    waits(strict);
    takes_turns();
    must(fs::remove_dir_all(DIR), "remove");
}
