//! How long a write of 4 KiB over other data and its `fdatasync` take, as a
//! database logs: alone and beside threads that create and remove files, in a
//! file that lies in one piece and in one of a thousand. Printed as lines
//! `bench <name> <value> us`, the median and the 99th percentile. The numbers
//! are not judged.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Instant;

use cases::bench;
use cases::identity::must;

const BLOCK: usize = 4096;
const PIECES: u64 = 1000;
const SYNCS: u64 = 2000;
/// They leave one of four CPUs to the thread that syncs.
const OTHERS: usize = 3;

/// A file with `PIECES` blocks of data, `apart` blocks from one to the next.
fn file(path: &str, apart: u64) -> File {
    let file = must(File::create(path), "create");
    for at in 0..PIECES {
        let offset = at * apart * BLOCK as u64;
        must(file.write_all_at(&[1; BLOCK], offset), "fill");
    }
    must(file.sync_all(), "fsync");
    file
}

/// The median and the 99th percentile of the time in microseconds that a
/// write to each of the blocks in turn takes until it is on the disk.
fn syncs(file: &File, apart: u64) -> [f64; 2] {
    let mut each: Vec<f64> = (0..SYNCS)
        .map(|at| {
            // 7 has no factor in common with the count, so every block has
            // its turn, and none follows its neighbour.
            let offset = at * 7 % PIECES * apart * BLOCK as u64;
            let start = Instant::now();
            must(file.write_all_at(&[2; BLOCK], offset), "write");
            must(file.sync_data(), "fdatasync");
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    each.sort_by(f64::total_cmp);
    [each[each.len() / 2], each[each.len() * 99 / 100]]
}

/// Runs `work` while the other threads create and remove files.
fn beside_names<T>(work: impl FnOnce() -> T) -> T {
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        for other in 0..OTHERS {
            let done = &done;
            scope.spawn(move || {
                let dir = format!("/bench-names-{other}");
                must(fs::create_dir(&dir), "mkdir");
                while !done.load(Ordering::Relaxed) {
                    for name in 0..100 {
                        must(File::create(format!("{dir}/{name}")), "create a name");
                    }
                    for name in 0..100 {
                        must(fs::remove_file(format!("{dir}/{name}")), "remove a name");
                    }
                }
                must(fs::remove_dir(&dir), "rmdir");
            });
        }
        let result = work();
        done.store(true, Ordering::Relaxed);
        result
    })
}

fn main() {
    let mut report = bench::report();
    for (kind, apart) in [("whole", 1), ("pieces", 2)] {
        let path = format!("/bench-syncs-{kind}");
        let file = file(&path, apart);
        let alone = syncs(&file, apart);
        let beside = beside_names(|| syncs(&file, apart));
        for (when, [median, last]) in [("alone", alone), ("beside_names", beside)] {
            report(&format!("syncs_{kind}_{when}_p50"), median, "us");
            report(&format!("syncs_{kind}_{when}_p99"), last, "us");
        }
        must(fs::remove_file(path), "remove");
    }
}
