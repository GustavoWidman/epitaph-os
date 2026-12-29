//! Page faults of several threads at the same time, in the same pages and
//! around the same changes. Each thread has a word of its own in every page,
//! so a page that two faults brought twice, or a copy that missed a store,
//! shows as a word that is not what its thread wrote.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::memory::{
    Region, MADV_DONTNEED, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_NONE, PROT_READ,
    PROT_RW,
};
use cases::raw::{self, call, Sys};
use cases::{cpu, fail, sys};

const THREADS: usize = 4;
const PAGES: usize = 64;
const ROUNDS: u64 = 60;

fn memfd() -> File {
    let name = raw::text("pages");
    let fd = call(Sys::memfd_create, [raw::at(&name), 0])
        .unwrap_or_else(|errno| fail(format!("memfd_create: {errno}")));
    // SAFETY: the descriptor is new and no one else's.
    unsafe { File::from_raw_fd(fd as i32) }
}

fn main() {
    cpu::need(2);
    let before = resident_pages();
    let text = vec![7u8; PAGES * PAGE];
    let file = memfd();
    must((&file).write_all(&text), "fill the file");

    for round in 1..=ROUNDS {
        first_touch(MAP_PRIVATE | MAP_ANONYMOUS, None, round);
        first_touch(MAP_SHARED | MAP_ANONYMOUS, None, round);
        first_touch(MAP_PRIVATE, Some(&file), round);
        first_touch(MAP_SHARED, Some(&file), round);
        after_fork(round);
    }
    beside_changes();
    beside_each_other();

    // The kernel may count for each CPU and be a little behind, but not by
    // what a page for each round would be.
    let after = resident_pages();
    let most = PAGES as u64 * ROUNDS / 8;
    if after.abs_diff(before) > most {
        fail(format!("{before} resident pages became {after}"));
    }
}

/// The word of thread `of` in page `page`.
fn word(region: &Region, page: usize, of: usize) -> &AtomicU64 {
    // SAFETY: the region is mapped as long as its threads run, and all
    // accesses to it are atomic.
    unsafe { &*region.page(page).wrapping_add(64 * (of + 1)).cast() }
}

/// What thread `of` writes into `page` in round `round`.
fn value(round: u64, page: usize, of: usize) -> u64 {
    round << 32 | (page as u64) << 8 | (of as u64 + 1)
}

/// Runs `work` in all threads, which start as close together as they can. Each
/// sleeps until all are there. If it looked again and again instead, it would
/// keep a CPU of the host busy, which the last one may be waiting for. They wake
/// one after the other, and wait for each other without sleep then, but no
/// longer than a moment.
fn together(work: impl Fn(usize) + Sync) {
    const MOMENT: Duration = Duration::from_millis(1);
    let count = cpu::usable().len().min(THREADS);
    let (there, awake) = (Barrier::new(count), AtomicUsize::new(0));
    thread::scope(|scope| {
        for of in 0..count {
            let (there, awake, work) = (&there, &awake, &work);
            scope.spawn(move || {
                there.wait();
                let start = Instant::now();
                awake.fetch_add(1, Ordering::SeqCst);
                while awake.load(Ordering::SeqCst) < count && start.elapsed() < MOMENT {
                    std::hint::spin_loop();
                }
                work(of);
            });
        }
    });
}

/// All threads write to every page, and find in it what the others wrote.
fn write_all(region: &Region, round: u64) {
    together(|of| {
        for page in 0..PAGES {
            // Every other round half of the threads reads first, which maps
            // a page that the store then has to replace.
            if round.is_multiple_of(2) && of % 2 == 1 {
                word(region, page, of).load(Ordering::SeqCst);
            }
            word(region, page, of).store(value(round, page, of), Ordering::SeqCst);
        }
    });
    let threads = cpu::usable().len().min(THREADS);
    for page in 0..PAGES {
        for of in 0..threads {
            let found = word(region, page, of).load(Ordering::SeqCst);
            if found != value(round, page, of) {
                fail(format!(
                    "round {round}: page {page} has {found:#x} of thread {of}"
                ));
            }
        }
    }
}

/// Memory that nobody has used yet, or that only the file has.
fn first_touch(flags: i32, file: Option<&File>, round: u64) {
    let fd = file.map_or(-1, AsRawFd::as_raw_fd);
    let region = must(Region::map(PAGES, PROT_RW, flags, fd), "mmap");
    write_all(&region, round);
    if file.is_some() {
        for page in 0..PAGES {
            expect(region.get(page), 7, "the rest of a page of the file");
        }
    }
    region.unmap(0..PAGES);
}

/// Memory that a child has as well: each of both keeps its own.
fn after_fork(round: u64) {
    let region = Region::anonymous(PAGES, MAP_PRIVATE);
    for page in 0..PAGES {
        word(&region, page, THREADS).store(value(round, page, THREADS), Ordering::SeqCst);
    }
    let (mut ours, mut theirs) = must(UnixStream::pair(), "socketpair");
    let child = sys::spawn(|| {
        for page in 0..PAGES {
            let old = word(&region, page, THREADS);
            if old.load(Ordering::SeqCst) != value(round, page, THREADS) {
                return 2;
            }
            if word(&region, page, 0).load(Ordering::SeqCst) != 0 {
                return 3;
            }
            old.store(0, Ordering::SeqCst);
        }
        let _ = theirs.read(&mut [0]);
        match (0..PAGES).all(|page| word(&region, page, 0).load(Ordering::SeqCst) == 0) {
            true => 0,
            false => 4,
        }
    });
    write_all(&region, round);
    for page in 0..PAGES {
        let old = word(&region, page, THREADS).load(Ordering::SeqCst);
        expect(old, value(round, page, THREADS), "what was there before");
    }
    must(ours.write_all(b"x"), "tell the child");
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    region.unmap(0..PAGES);
}

/// Threads that use their pages while another one drops some of them, and
/// maps, protects and unmaps what is between them.
fn beside_changes() {
    const LAPS: u64 = 400;
    // Of each four pages one is used, one is dropped again and again, and
    // the other two change all the time.
    let region = Region::anonymous(PAGES, MAP_PRIVATE);
    let is_over = AtomicBool::new(false);
    together(|of| {
        if of == 0 {
            for lap in 0..LAPS {
                let at = (lap as usize * 4) % PAGES;
                must(region.advise(at + 1..at + 2, MADV_DONTNEED), "madvise");
                region.protect(at + 2..at + 3, PROT_READ);
                region.get(at + 2);
                region.protect(at + 2..at + 4, PROT_NONE);
                region.protect(at + 2..at + 4, PROT_RW);
                region.set(at + 3, 1);
                let other = Region::anonymous(3, MAP_PRIVATE);
                other.set(1, 1);
                other.unmap(0..3);
            }
            is_over.store(true, Ordering::SeqCst);
            return;
        }
        let mut lap = 0;
        while !is_over.load(Ordering::SeqCst) {
            lap += 1;
            for at in (0..PAGES).step_by(4) {
                let kept = word(&region, at, of);
                let old = kept.swap(lap, Ordering::SeqCst);
                expect(old, lap - 1, "a word nobody else writes");
                let dropped = word(&region, at + 1, of);
                dropped.store(lap, Ordering::SeqCst);
                let found = dropped.load(Ordering::SeqCst);
                if found != 0 && found != lap {
                    fail(format!("{found} where {lap} or nothing has to be"));
                }
            }
        }
    });
    region.unmap(0..PAGES);
}

/// Threads that each drop pages of their own, which lie between those of the
/// others, and pages that all of them store to. One of those is dropped by all
/// threads at the same time, the others by one thread after the other. A store
/// through an entry that a TLB should have lost goes to memory that another
/// page may have by then, so the words of the other threads have to stay empty
/// in a page that only one uses.
fn beside_each_other() {
    /// With four CPUs on an idle host, a CPU that is not asked for a flush
    /// shows within 20 laps, and two threads that take the same entry out of
    /// a table within 600, which take 0.1 s. A busy host runs the threads
    /// side by side less often, and can need 50 ms for a lap.
    const LENGTH: Duration = Duration::from_secs(1);
    const LEAST: u64 = 100;
    let region = Region::anonymous(PAGES, MAP_PRIVATE);
    let threads = cpu::usable().len().min(THREADS);
    together(|of| {
        let own = |lap: u64| (lap as usize * (threads + 1) + of) % (PAGES / 8 * (threads + 1));
        let start = Instant::now();
        let mut lap = 0;
        while lap < LEAST || start.elapsed() < LENGTH {
            lap += 1;
            let (page, all) = (own(lap), threads + lap as usize % 4 * (threads + 1));
            let mine = word(&region, page, of);
            expect(mine.load(Ordering::SeqCst), 0, "a page that was dropped");
            mine.store(lap, Ordering::SeqCst);
            word(&region, all, of).store(lap, Ordering::SeqCst);
            expect(mine.load(Ordering::SeqCst), lap, "what was stored there");
            for other in (0..threads).filter(|&other| other != of) {
                let found = word(&region, page, other).load(Ordering::SeqCst);
                expect(found, 0, "a word of a page that nobody else uses");
            }
            must(region.advise(page..page + 1, MADV_DONTNEED), "madvise");
            let found = word(&region, all, of).load(Ordering::SeqCst);
            if found != 0 && found != lap {
                fail(format!("{found} where {lap} or nothing has to be"));
            }
            if lap % 4 == 0 || lap % 5 == of as u64 {
                must(region.advise(all..all + 1, MADV_DONTNEED), "madvise");
            }
        }
    });
    region.unmap(0..PAGES);
}

/// The resident pages of the process, as the kernel counts them.
fn resident_pages() -> u64 {
    let text = must(std::fs::read_to_string("/proc/self/statm"), "statm");
    let resident = text.split_whitespace().nth(1);
    resident
        .and_then(|pages| pages.parse().ok())
        .expect("a number")
}
