//! Stores through a mapping while blocks are taken out of the file before
//! them and put in: each is in the file afterwards, where it was or where
//! the change moved it to.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::must;
use cases::memory::Region;
use cases::raw::{call, Sys};
use disk::written::{Rng, PAGE};

const PATH: &str = "/shifted-stores";
const PAGES: usize = 48;
const STORERS: usize = 3;
/// Where blocks come and go, before every page that is stored to.
const PLACE: usize = 4;
const COLLAPSE_RANGE: u64 = 8;
const INSERT_RANGE: u64 = 0x20;
const PROT_READ_WRITE: i32 = 3;
const MAP_SHARED: i32 = 1;

fn page_of(storer: usize) -> usize {
    PLACE + 4 + storer * 8
}

fn main() {
    let mut options = File::options();
    options.read(true).write(true).create_new(true);
    let file = &must(options.open(PATH), "create");
    must(file.write_all_at(&vec![0; PAGES * PAGE], 0), "write");
    let map = Region::map(PAGES, PROT_READ_WRITE, MAP_SHARED, file.as_raw_fd());
    let map = &map.unwrap_or_else(|errno| fail(format!("mmap: errno {errno}")));
    let word = |page: usize| map.page(page).cast::<u64>();
    let word = &word;
    let turn = &Barrier::new(STORERS + 1);
    let rounds = if cases::emulated() { 200 } else { 4000 };
    let limit = Instant::now() + Duration::from_secs(5);
    let is_last =
        |round: u64| round == rounds || round.is_multiple_of(100) && Instant::now() > limit;
    let over = &AtomicBool::new(false);
    thread::scope(|scope| {
        for storer in 0..STORERS {
            scope.spawn(move || {
                let mut rng = Rng(storer as u64);
                for round in 1.. {
                    turn.wait();
                    if over.load(Ordering::SeqCst) {
                        return;
                    }
                    for _ in 0..rng.below(2000) {
                        std::hint::spin_loop();
                    }
                    // SAFETY: the page is mapped, and the file has it.
                    unsafe { word(page_of(storer)).write_volatile(round) };
                    turn.wait();
                }
            });
        }
        for round in 1.. {
            // Mapped, for the store to find it so.
            for storer in 0..STORERS {
                // SAFETY: the page is mapped, and the file has it.
                unsafe { word(page_of(storer)).read_volatile() };
            }
            let insert = round % 2 == 1;
            let mode = if insert { INSERT_RANGE } else { COLLAPSE_RANGE };
            turn.wait();
            let (at, len) = ((PLACE * PAGE) as u64, PAGE as u64);
            let shifted = call(Sys::fallocate, [file.as_raw_fd() as u64, mode, at, len]);
            turn.wait();
            if shifted != Ok(0) {
                fail(format!("round {round}, mode {mode:#x}: {shifted:?}"));
            }
            for storer in 0..STORERS {
                let page = page_of(storer);
                let moved = if insert { page + 1 } else { page - 1 };
                let held = [page, moved].map(|page| {
                    let mut bytes = [0; 8];
                    let read = file.read_exact_at(&mut bytes, (page * PAGE) as u64);
                    must(read, "read");
                    u64::from_le_bytes(bytes)
                });
                if !held.contains(&round) {
                    fail(format!(
                        "round {round}, mode {mode:#x}: the store to page {page} is lost, \
                         pages {page} and {moved} have {held:?}"
                    ));
                }
            }
            if is_last(round) {
                over.store(true, Ordering::SeqCst);
                turn.wait();
                break;
            }
        }
    });
    must(fs::remove_file(PATH), "remove");
}
