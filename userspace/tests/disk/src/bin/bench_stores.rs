//! What the first store to a page of a shared mapping costs, on ext4 and on a
//! tmpfs: to pages that a read mapped before, and to pages that nothing did,
//! each when the file's pages are dirty and when they are clean. Prints lines
//! `bench <name> <value> <unit>` on /dev/console, per page; the least of
//! several rounds, as a write-back may come between.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::time::Instant;

use cases::bench;
use cases::identity::must;
use cases::memory::{Region, MAP_SHARED, PAGE, PROT_RW};

const PAGES: usize = 4096;
const ROUNDS: usize = 8;

/// Nanoseconds for each page that `touch` goes through.
fn per_page(touch: impl Fn(usize)) -> f64 {
    let start = Instant::now();
    (0..PAGES).for_each(touch);
    start.elapsed().as_nanos() as f64 / PAGES as f64
}

/// The time of a read of each page, or none, and of a store to each after it.
fn round(file: &File, contents: &[u8], is_clean: bool, reads: bool) -> [f64; 2] {
    must(file.write_all_at(contents, 0), "write");
    if is_clean {
        must(file.sync_all(), "fsync");
    }
    let pages = Region::map(PAGES, PROT_RW, MAP_SHARED, file.as_raw_fd());
    let pages = must(pages, "map");
    let read = match reads {
        true => per_page(|page| {
            pages.get(page);
        }),
        false => 0.0,
    };
    [read, per_page(|page| pages.set(page, 2))]
}

fn main() {
    let mut report = bench::report();
    let contents = vec![1; PAGES * PAGE];
    for (name, path) in [("ext4", "/bench-stores"), ("tmpfs", "/tmp/bench-stores")] {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(true);
        let file = must(options.open(path), "create");
        for (state, is_clean) in [("dirty", false), ("clean", true)] {
            let least = |reads: bool| {
                (0..ROUNDS)
                    .map(|_| round(&file, &contents, is_clean, reads))
                    .fold([f64::INFINITY; 2], |least, now| {
                        [least[0].min(now[0]), least[1].min(now[1])]
                    })
            };
            let [read, store] = least(true);
            report(&format!("{name}_{state}_read"), read, "ns");
            report(&format!("{name}_{state}_store_after_read"), store, "ns");
            let [_, store] = least(false);
            report(&format!("{name}_{state}_store_only"), store, "ns");
        }
        must(fs::remove_file(path), "remove");
    }
}
