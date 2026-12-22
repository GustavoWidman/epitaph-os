//! The longest that others wait while a process does something to a lot of
//! memory: a process on the same CPU, and a thread on another one that uses
//! other memory. Each prints one line `bench <name> <value> <unit>` to
//! /dev/console, where it lands in the boot's log on any kernel. The numbers
//! are not judged: the test passes whenever it runs to the end.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use cases::memory::{
    Region, MADV_DONTNEED, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_NONE, PROT_READ,
};
use cases::{bench, cpu, gap, sys};

const MAP_NORESERVE: c_int = 0x4000;
const MADV_POPULATE_READ: c_int = 22;
const ROUNDS: usize = 3;

type Work = fn(Region);

const WORKS: &[(&str, Work)] = &[
    ("munmap", |memory| drop(memory)),
    ("discard", |memory| {
        memory
            .advise(0..memory.pages, MADV_DONTNEED)
            .expect("dropping the pages");
    }),
    ("protect", |memory| {
        memory.protect(0..memory.pages, PROT_NONE);
    }),
    // With the end of the child, and of the memory.
    ("fork", |memory| {
        sys::wait(sys::spawn(|| 0));
        drop(memory);
    }),
];

/// Memory that is all there to read, for which its tables are all it takes.
fn filled(gib: usize) -> Region {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
    let memory = Region::map((gib << 30) / PAGE, PROT_READ, flags, -1).expect("mapping");
    memory
        .advise(0..memory.pages, MADV_POPULATE_READ)
        .expect("filling the memory");
    memory
}

/// The longest gaps that a process on the same CPU and a thread on another
/// one see, and how long the work takes.
fn gaps(state: &[AtomicU32], gib: usize, work: Work) -> [Duration; 3] {
    let (busy, done) = (&state[0], &state[1]);
    busy.store(0, Ordering::SeqCst);
    done.store(0, Ordering::SeqCst);
    let seen = [&state[2], &state[3]];
    cpu::pin(0);
    let neighbour = sys::spawn(|| {
        while busy.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let longest = gap::longest(Instant::now(), done, || {});
        seen[0].store(longest.as_micros() as u32, Ordering::SeqCst);
        0
    });
    let memory = filled(gib);
    let whole = std::thread::scope(|scope| {
        scope.spawn(|| {
            cpu::pin(1);
            let page = Region::anonymous(1, MAP_PRIVATE);
            busy.store(1, Ordering::SeqCst);
            let longest = gap::longest(Instant::now(), done, || {
                // SAFETY: the page is there, and only this thread uses it.
                unsafe { page.at.write_volatile(1) };
                page.advise(0..1, MADV_DONTNEED).expect("dropping a page");
            });
            seen[1].store(longest.as_micros() as u32, Ordering::SeqCst);
        });
        // The neighbour gets the CPU before the work begins.
        std::thread::sleep(Duration::from_millis(5));
        let begun = Instant::now();
        work(memory);
        let whole = begun.elapsed();
        done.store(1, Ordering::SeqCst);
        whole
    });
    sys::wait(neighbour);
    let micros = |at: usize| Duration::from_micros(seen[at].load(Ordering::SeqCst).into());
    [micros(0), micros(1), whole]
}

fn main() {
    if cpu::usable().len() < 2 {
        return;
    }
    let mut report = bench::report();
    let state = Region::anonymous(1, MAP_SHARED);
    // SAFETY: the page is there for as long as the program, and only used as
    // these.
    let state = unsafe { std::slice::from_raw_parts(state.at.cast::<AtomicU32>(), 4) };
    for gib in [1, 16] {
        for &(name, work) in WORKS {
            let rounds: Vec<_> = (0..ROUNDS).map(|_| gaps(state, gib, work)).collect();
            for (at, what) in ["same_cpu_gap", "same_memory_gap", "time"]
                .iter()
                .enumerate()
            {
                let least = rounds.iter().map(|round| round[at]).min();
                let micros = least.unwrap_or_default().as_nanos() as f64 / 1e3;
                report(&format!("{name}_{gib}g_{what}"), micros, "us");
            }
        }
    }
}
