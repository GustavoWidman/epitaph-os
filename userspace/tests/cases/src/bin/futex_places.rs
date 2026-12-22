//! Who waits on a word in shared memory waits for that place of what is
//! mapped, whichever page is there, and hears of nothing else once it is gone.

use std::fs;
use std::io::{pipe, Read, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};

use cases::identity::{expect, must};
use cases::ipc::{until, until_asleep};
use cases::memory::{file, Region, MAP_ANONYMOUS, MAP_SHARED, PAGE, PROT_RW};
use cases::raw::{call, Sys};
use cases::{fail, sys};

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const MADV_REMOVE: i32 = 9;
const SIGKILL: i32 = 9;

/// Wakes one who waits on the word at the start of `page`, and returns how
/// many that were.
fn wake(region: &Region, page: usize) -> u64 {
    let word = region.page(page) as u64;
    must(call(Sys::futex, [word, FUTEX_WAKE, 1, 0, 0, 0]), "a wake")
}

/// A process that sleeps on the second page of `region` until it is woken.
fn sleeper(region: &Region) -> sys::Pid {
    let child = sys::spawn(|| {
        let word = region.page(1) as u64;
        must(call(Sys::futex, [word, FUTEX_WAIT, 0, 0, 0, 0]), "a wait");
        0
    });
    until_asleep(child);
    child
}

/// A page that goes and one that comes in its place are one place.
fn other_pages() {
    let shared = file(4);
    let map = || {
        let region = Region::map(4, PROT_RW, MAP_SHARED, shared.as_raw_fd());
        must(region, "a mapping of the file")
    };
    let (one, other) = (map(), map());
    one.number();
    one.set(1, 0);
    let child = sleeper(&one);
    must(shared.set_len(0), "no pages");
    must(shared.set_len(4 * PAGE as u64), "new pages");
    expect(wake(&other, 2), 0, "a wake of the next page");
    expect(wake(&other, 1), 1, "a wake after the file was cut");
    expect(sys::exit_code(sys::wait(child)), Some(0), "the sleeper");

    let memory = must(
        Region::map(4, PROT_RW, MAP_SHARED | MAP_ANONYMOUS, -1),
        "shared memory",
    );
    memory.set(2, 1);
    let child = sleeper(&memory);
    expect(memory.advise(0..4, MADV_REMOVE), Ok(()), "MADV_REMOVE");
    expect(wake(&memory, 2), 0, "a wake of the next page");
    expect(wake(&memory, 1), 1, "a wake after the pages were removed");
    expect(sys::exit_code(sys::wait(child)), Some(0), "the sleeper");
}

const WAITERS: usize = 64;
/// As many as one `futex_waitv` takes.
const WORDS: usize = 128;

/// `struct futex_waitv` for a word of 32 bits.
#[repr(C)]
struct Wanted {
    value: u64,
    address: u64,
    flags: u32,
    reserved: u32,
}

/// Sleeps on the first words of the pages from `first` on.
fn wait_on(region: &Region, first: usize) {
    let wanted = |page| Wanted {
        value: 0,
        address: region.page(first + page) as u64,
        flags: 2,
        reserved: 0,
    };
    let words: Vec<Wanted> = (0..WORDS).map(wanted).collect();
    let args = [words.as_ptr() as u64, WORDS as u64, 0, 0, 0];
    let woken = call(Sys::futex_waitv, args);
    fail(format!("a wait on memory that is gone ended: {woken:?}"));
}

/// Threads wait on shared memory that another one of them unmaps. Whoever
/// gets the pages next wakes none of them.
fn gone_pages() {
    const NEW: usize = 20_000;
    let (mut heard, tell) = must(pipe(), "pipe");
    let child = sys::spawn(|| {
        let region = Region::map(WAITERS * WORDS, PROT_RW, MAP_SHARED | MAP_ANONYMOUS, -1);
        let region = must(region, "shared memory");
        let started = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for at in 0..WAITERS {
                let (region, started) = (&region, &started);
                scope.spawn(move || {
                    started.fetch_add(1, Ordering::Relaxed);
                    wait_on(region, at * WORDS);
                });
            }
            until("threads starting", || {
                started.load(Ordering::Relaxed) == WAITERS
            });
            until("threads going to sleep", || asleep() == WAITERS);
            region.unmap(0..WAITERS * WORDS);
            must((&tell).write_all(b"."), "tell");
            loop {
                std::thread::park();
            }
        })
    });
    drop(tell);
    must(heard.read_exact(&mut [0]), "what the waiting process tells");
    let region = Region::map(NEW, PROT_RW, MAP_SHARED | MAP_ANONYMOUS, -1);
    let region = must(region, "new shared memory");
    let woken: u64 = (0..NEW).map(|page| wake(&region, page)).sum();
    expect(woken, 0, "wakes of new memory that reached somebody");
    // SAFETY: the child is there until it is waited for.
    unsafe { sys::kill(child, SIGKILL) };
    sys::wait(child);
}

/// How many threads of the calling process sleep.
fn asleep() -> usize {
    let threads = must(fs::read_dir("/proc/self/task"), "the threads");
    let is_asleep = |stat: &String| {
        let state = stat.rsplit(')').next().unwrap_or_default().trim_start();
        state.starts_with('S')
    };
    let stats = threads.flatten().map(|thread| thread.path().join("stat"));
    let stats = stats.filter_map(|path| fs::read_to_string(path).ok());
    stats.filter(is_asleep).count()
}

fn main() {
    other_pages();
    gone_pages();
}
