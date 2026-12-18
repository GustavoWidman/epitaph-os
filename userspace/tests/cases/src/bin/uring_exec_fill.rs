// standalone: Executes itself through /proc/self/exe.
//! A program becomes another while a worker of io_uring still reads into
//! its memory. Threads first map and unmap at the same time, so that CPUs
//! take the old address space's lock together and count the pages their
//! faults bring on the side. The worker then holds the last reference to
//! the old address space, and every page it brought there is counted by
//! the time that goes.

use std::ffi::{c_int, c_void};
use std::hint::spin_loop;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::memory::{self, Region, MAP_PRIVATE, PAGE};
use cases::uring::{sqe, Op, Ring, Sqe};
use cases::{cpu, fail, sys};

/// The pages the worker reads into: long enough a read that the new
/// program is running before it is over.
const PAGES: usize = 16 * 1024;
const ROUNDS: usize = 8;
/// How long threads map and unmap before the read.
const CROWD: Duration = Duration::from_millis(20);
/// What the new program exits with.
const RAN: c_int = 6;

extern "C" {
    fn mincore(addr: *mut c_void, len: usize, vector: *mut u8) -> c_int;
}

/// Has every CPU map and unmap a page over and over for a while.
fn crowd(cpus: usize) {
    let deadline = Instant::now() + CROWD;
    thread::scope(|scope| {
        for _ in 0..cpus {
            scope.spawn(|| {
                while Instant::now() < deadline {
                    Region::anonymous(1, MAP_PRIVATE).set(0, 1);
                }
            });
        }
    });
}

/// Whether the page at `at` is in memory.
fn is_resident(at: *mut u8) -> bool {
    let mut vector = 0u8;
    // SAFETY: one page, and a byte for it.
    let result = unsafe { mincore(at.cast(), PAGE, &mut vector) };
    must(memory::done(result), "mincore");
    vector & 1 == 1
}

/// Starts a read of a file of holes into new memory, and runs the program
/// again as soon as a worker has begun to fill it.
fn run(cpus: usize) -> c_int {
    crowd(cpus);
    let file = memory::file(PAGES);
    must(file.write_at(b"!", 0), "write");
    let buffer = Region::anonymous(PAGES, MAP_PRIVATE);
    // SAFETY: the mapping is this process's, and nothing else uses it.
    let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.at, PAGES * PAGE) };
    let ring = Ring::new(8);
    ring.push(Sqe::new(Op::READ, 1).on(&file).into(bytes).with(sqe::ASYNC));
    must(ring.submit(), "io_uring_enter");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !is_resident(buffer.at) {
        if Instant::now() >= deadline {
            fail("no worker began the read");
        }
        spin_loop();
    }
    let error = Command::new("/proc/self/exe").arg("ran").exec();
    eprintln!("exec: {error}");
    1
}

fn main() {
    if std::env::args().nth(1).is_some() {
        std::process::exit(RAN);
    }
    let cpus = cpu::need(2).len();
    for _ in 0..ROUNDS {
        let child = sys::spawn(|| run(cpus));
        expect(
            sys::exit_code(sys::wait(child)),
            Some(RAN),
            "the new program",
        );
    }
}
