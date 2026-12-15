//! Programs that take memory without end, one after the other, while others
//! keep writing, syncing and reading files. Each time the machine runs out,
//! those that offered to end do so, in the middle of such work, then the one
//! that takes it, and nobody else comes to harm.

use std::fs::{self, File};
use std::hint::black_box;
use std::io::{Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use disk::written::{must, Rng};

const MIB: usize = 1 << 20;
const SIGKILL: i32 = 9;

/// How a program takes memory.
const HOGS: [&str; 3] = ["touch", "threads", "read"];
/// How many threads work on files meanwhile.
const WORKERS: usize = 2;
/// How many files each of them must have done after a program ended.
const ROUNDS: usize = 3;
/// How many programs that work on files, too, are to end before the one that
/// takes memory.
const VOLUNTEERS: usize = 3;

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

fn hog(how: &str) -> ! {
    let total = meminfo("MemTotal");
    match how {
        "threads" => thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| take(total, how));
            }
        }),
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
            end_by_kill(&mut start(how), &format!("the one that takes it by {how}"));
            for (path, mut volunteer) in volunteers {
                end_by_kill(&mut volunteer, "a volunteer");
                let _ = fs::remove_file(path);
            }
            println!("{how}: ended after {} ms", began.elapsed().as_millis());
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
