//! One program cuts a file while another makes it longer again: what is
//! stored through a mapping after both is in the file, and what the file has
//! is in the mapping. In a file on the disk and in one in memory.

use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::Region;
use cases::raw::{at, call, text, Sys};

const PATH: &str = "/truncated-by-two";
const PAGE: u64 = 4096;
const PAGES: usize = 4;
const LEN: u64 = PAGES as u64 * PAGE;
const TIME: Duration = Duration::from_secs(3);
const PROT_READ_WRITE: i32 = 3;
const MAP_SHARED: i32 = 1;

fn cut_and_grow(what: &str, file: &File) {
    must(file.set_len(LEN), "ftruncate");
    let map = Region::map(PAGES, PROT_READ_WRITE, MAP_SHARED, file.as_raw_fd());
    let map = map.unwrap_or_else(|errno| fail(format!("mmap: errno {errno}")));
    let word = |page: usize| map.page(page).cast::<u64>();
    let turn = &Barrier::new(2);
    let over = &AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(move || loop {
            turn.wait();
            if over.load(Ordering::SeqCst) {
                return;
            }
            must(file.set_len(LEN), "growing");
            turn.wait();
        });
        let start = Instant::now();
        let mut round = 0;
        while start.elapsed() < TIME {
            round += 1;
            turn.wait();
            must(file.set_len(0), "cutting");
            turn.wait();
            // The cut may have come last.
            must(file.set_len(LEN), "growing after both");
            for page in 0..PAGES {
                // SAFETY: the page is mapped, and the file has it.
                let old = unsafe { word(page).read_volatile() };
                expect(old, 0, &format!("{what}, round {round}: page {page}"));
                // SAFETY: as above.
                unsafe { word(page).write_volatile(round) };
                let mut stored = [0; 8];
                let from = page as u64 * PAGE;
                must(file.read_exact_at(&mut stored, from), "pread");
                expect(
                    u64::from_ne_bytes(stored),
                    round,
                    &format!("{what}, round {round}: what was stored to page {page}"),
                );
            }
        }
        over.store(true, Ordering::SeqCst);
        turn.wait();
    });
}

fn main() {
    let mut options = File::options();
    options.read(true).write(true).create_new(true);
    let file = must(options.open(PATH), "create");
    must(fs::remove_file(PATH), "unlink");
    cut_and_grow("on the disk", &file);
    let name = text("cut");
    let memory = must(call(Sys::memfd_create, [at(&name), 0]), "memfd_create");
    // SAFETY: a new descriptor, which nothing else has.
    let memory = unsafe { File::from_raw_fd(memory as i32) };
    cut_and_grow("in memory", &memory);
}
