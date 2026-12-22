//! Calls that go over a lot of memory, or a long list, leave the CPU to
//! others meanwhile, and end soon once their process is killed.

use std::ffi::c_int;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use cases::aio::{self, Context, Iocb};
use cases::identity::must;
use cases::memory::{
    file, Region, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_NONE, PROT_READ,
    PROT_RW,
};
use cases::raw::{call, Sys, EFAULT};
use cases::supervise::end_with_parent;
use cases::turns::is_epitaph;
use cases::uring::{register, sqe, Op, Ring, Sqe};
use cases::{cpu, emulated, fail, gap, shared_host, sys};

const MAP_NORESERVE: c_int = 0x4000;
const MADV_POPULATE_READ: c_int = 22;
const MADV_GUARD_INSTALL: c_int = 102;
const GIB: usize = 1 << 30;

/// What the child says of its call, 0 or 1 each.
struct Words {
    begun: AtomicU32,
    done: AtomicU32,
}

/// Memory that takes none until it is used, and only for tables if it is only
/// read.
fn reserve(bytes: usize, prot: c_int) -> Region {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let mapped = Region::map(bytes / PAGE, prot, flags, -1);
    mapped.unwrap_or_else(|errno| fail(format!("mapping {bytes} bytes failed with {errno}")))
}

/// `bytes` bytes to write to, all the same few pages over and over.
fn sink(bytes: usize) -> Region {
    const ONCE: usize = 4 << 20;
    let few = file(ONCE / PAGE);
    let all = reserve(bytes.next_multiple_of(ONCE), PROT_NONE);
    for start in (0..all.pages * PAGE).step_by(ONCE) {
        let args = [
            all.at as u64 + start as u64,
            ONCE as u64,
            PROT_RW as u64,
            (MAP_SHARED | MAP_FIXED) as u64,
            few.as_raw_fd() as u64,
            0,
        ];
        must(call(Sys::mmap, args), "mapping the same pages again");
    }
    all
}

fn populate(size: usize) -> Result<u64, i32> {
    let memory = reserve(size * GIB, PROT_READ);
    memory
        .advise(0..memory.pages, MADV_POPULATE_READ)
        .map(|()| 0)
}

fn guard(size: usize) -> Result<u64, i32> {
    let memory = reserve(size * GIB, PROT_RW);
    memory
        .advise(0..memory.pages, MADV_GUARD_INSTALL)
        .map(|()| 0)
}

/// Asks where `millions` million pages are, each of them at address 0.
fn move_pages(millions: usize) -> Result<u64, i32> {
    let count = millions << 20;
    let addresses = reserve(count * 8, PROT_READ);
    let places = sink(count * 4);
    let (from, to) = (addresses.at as u64, places.at as u64);
    call(Sys::move_pages, [0, count as u64, from, 0, to, 0])
}

fn mincore(size: usize) -> Result<u64, i32> {
    let memory = reserve(size * GIB, PROT_NONE);
    let found = sink(memory.pages);
    let len = (memory.pages * PAGE) as u64;
    call(Sys::mincore, [memory.at as u64, len, found.at as u64])
}

/// Copies the same memory over itself, `size` times 256 MiB of it.
fn copy(size: usize) -> Result<u64, i32> {
    const VECTORS: usize = 1024;
    let piece = size << 18;
    let memory = Region::anonymous(2 * piece / PAGE, MAP_PRIVATE);
    let vectors = |at: usize| vec![[memory.at as u64 + at as u64, piece as u64]; VECTORS];
    let (local, remote) = (vectors(0), vectors(piece));
    let (to, from) = (local.as_ptr() as u64, remote.as_ptr() as u64);
    let (pid, count) = (u64::from(std::process::id()), VECTORS as u64);
    call(Sys::process_vm_readv, [pid, to, count, from, count, 0])
}

/// Replaces all files of a ring's table again and again.
fn replace_files(size: usize, flags: u8) -> Result<u64, i32> {
    const FILES: usize = 512;
    let none = [-1i32; FILES];
    let ring = Ring::new((size * 1024) as u32);
    ring.register_all(register::FILES, &none)?;
    let update = Sqe::new(Op::FILES_UPDATE, 1).at(none.as_ptr() as u64, FILES as u32);
    (0..size * 1024).for_each(|_| ring.push(update.with(flags)));
    ring.submit().map(u64::from)
}

fn update_files(size: usize) -> Result<u64, i32> {
    replace_files(size, 0)
}

fn update_files_in_a_chain(size: usize) -> Result<u64, i32> {
    replace_files(size, sqe::IO_LINK)
}

/// Reads 256 MiB of nothing, `size` times.
fn read_holes(size: usize) -> Result<u64, i32> {
    const BYTES: usize = 256 << 20;
    let holes = file(BYTES / PAGE);
    let to = sink(BYTES);
    let ring = Ring::new(size as u32);
    let read = Sqe::new(Op::READ, 1).on(&holes);
    (0..size).for_each(|_| ring.push(read.at(to.at as u64, BYTES as u32)));
    ring.submit().map(u64::from)
}

/// Makes `size` times 1024 reads of 512 KiB of nothing in one call of AIO.
fn submit_reads(size: usize) -> Result<u64, i32> {
    const BYTES: usize = 512 << 10;
    let holes = file(BYTES / PAGE);
    let to = sink(BYTES);
    let count = size * 1024;
    let context = Context::create(count as u32)?;
    let read = Iocb::new(aio::PREAD, holes.as_raw_fd(), 1);
    let mut reads = vec![read.with(to.at, BYTES, 0); count];
    context.submit(&mut reads)
}

type Call = (&'static str, fn(usize) -> Result<u64, i32>, usize);

const CALLS: &[Call] = &[
    ("MADV_POPULATE_READ", populate, 16),
    ("MADV_GUARD_INSTALL", guard, 16),
    ("move_pages", move_pages, 8),
    ("mincore", mincore, 4096),
    ("process_vm_readv", copy, 4),
    ("updates of a ring's files", update_files, 4),
    ("a chain of them", update_files_in_a_chain, 4),
    ("reads of a ring", read_holes, 8),
    ("reads of AIO", submit_reads, 8),
];

/// Runs `call` in a child on the caller's CPU.
fn start(words: &Words, call: Call) -> sys::Pid {
    let (name, run, size) = call;
    words.begun.store(0, Ordering::SeqCst);
    words.done.store(0, Ordering::SeqCst);
    let child = sys::spawn(|| {
        end_with_parent();
        words.begun.store(1, Ordering::SeqCst);
        let result = run(size);
        words.done.store(1, Ordering::SeqCst);
        match result {
            Ok(_) => 0,
            Err(errno) => {
                eprintln!("{name} failed with {errno}");
                1
            }
        }
    });
    child
}

/// Whether the longest that `call` keeps others off its CPU is a small part of
/// the time it takes.
fn leaves_the_cpu(words: &Words, call: Call) -> bool {
    let begun = Instant::now();
    let child = start(words, call);
    let longest = gap::longest(begun, &words.done, || {});
    let whole = begun.elapsed();
    if sys::exit_code(sys::wait(child)) != Some(0) {
        fail(format!("{} failed", call.0));
    }
    eprintln!("{}: kept the CPU for {longest:?} of {whole:?}", call.0);
    longest <= (whole / 4).max(Duration::from_millis(150))
}

/// Whether a process that is killed in the middle of `call` is gone soon. On a
/// busy machine the call may be over before the signal, which shows nothing.
fn ends_when_killed(words: &Words, call: Call) -> bool {
    const TRIES: usize = 5;
    let took = (0..TRIES).find_map(|_| time_to_end(words, call));
    match took {
        Some(took) => eprintln!("{}: gone {took:?} after SIGKILL", call.0),
        None => eprintln!("{}: over before anybody could end it", call.0),
    }
    took.is_some_and(|took| took <= Duration::from_millis(500))
}

/// How long a process lives on that is killed in the middle of `call`. `None`
/// if the call was over by then.
fn time_to_end(words: &Words, (name, run, size): Call) -> Option<Duration> {
    let child = start(words, (name, run, size * 4));
    while words.begun.load(Ordering::SeqCst) == 0 {
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(40));
    if words.done.load(Ordering::SeqCst) != 0 {
        sys::wait(child);
        return None;
    }
    let killed = Instant::now();
    must(cases::raw::call(Sys::kill, [child as u64, 9]), "kill");
    sys::wait(child);
    Some(killed.elapsed())
}

fn main() {
    let state = Region::anonymous(1, MAP_SHARED);
    // SAFETY: the page is there for as long as the test, is all zeroes and
    // only used as this.
    let words = unsafe { &*state.at.cast::<Words>() };
    cpu::pin(0);

    let addresses = [state.at as u64];
    let nowhere = [0, 1, addresses.as_ptr() as u64, 0, 0, 0];
    let mut bad = Vec::new();
    if call(Sys::move_pages, nowhere) != Err(EFAULT) {
        bad.push("move_pages has nowhere to say where pages are".to_string());
    }
    let is_timed = !emulated() && !shared_host();
    for &call in CALLS.iter().filter(|_| is_timed) {
        if !leaves_the_cpu(words, call) {
            bad.push(format!("{} keeps the CPU", call.0));
        }
        // Linux goes on to the end of the others.
        let ends = is_epitaph() || matches!(call.0, "MADV_POPULATE_READ" | "process_vm_readv");
        if ends && !ends_when_killed(words, call) {
            bad.push(format!("{} goes on after SIGKILL", call.0));
        }
    }
    if !bad.is_empty() {
        fail(bad.join(", "));
    }
}
