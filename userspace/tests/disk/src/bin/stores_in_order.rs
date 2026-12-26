//! A program stores to the pages of a shared mapping in order, which readies
//! the pages after them as well. Few of the stores fault. Each of them
//! reaches the disk, also while the file is written back all the time, and
//! each after a write-back sets the times of the file.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::memory::{Region, MAP_SHARED, PAGE, PROT_RW};
use cases::raw::{call, Sys};
use disk::device::{Aligned, O_DIRECT};

const PAGES: usize = 1024;
const PATH: &str = "/stores-in-order";
/// `MS_SYNC`
const SYNC: u64 = 4;

/// The page faults of this process that read nothing.
fn faults() -> u64 {
    let mut usage = [0u64; 18];
    let args = [0, usage.as_mut_ptr() as u64];
    must(call(Sys::getrusage, args), "getrusage");
    usage[8]
}

/// The first byte of each page of the file, as the disk has it.
fn on_disk() -> Vec<u8> {
    let mut options = OpenOptions::new();
    let file = must(options.read(true).custom_flags(O_DIRECT).open(PATH), "open");
    let mut bytes = Aligned::new(PAGES * PAGE);
    must(file.read_exact_at(&mut bytes, 0), "read past the cache");
    bytes.iter().step_by(PAGE).copied().collect()
}

fn sync(mapped: &Region) {
    let args = [mapped.at as u64, (PAGES * PAGE) as u64, SYNC];
    expect(call(Sys::msync, args), Ok(0), "msync");
}

fn modified(file: &File) -> (i64, i64) {
    let file = must(file.metadata(), "stat");
    (file.mtime(), file.mtime_nsec())
}

fn main() {
    must(fs::write(PATH, vec![1; PAGES * PAGE]), "write");
    let mut options = OpenOptions::new();
    let file = must(options.read(true).write(true).open(PATH), "open");
    must(file.sync_all(), "fsync");
    let mapped = Region::map(PAGES, PROT_RW, MAP_SHARED, file.as_raw_fd());
    let mapped = must(mapped, "map");
    let store = |value| (0..PAGES).for_each(|page| mapped.set(page, value));

    // A write-back that comes by has some of them fault again.
    let is_cheap = (2..12).any(|value| {
        let before = faults();
        store(value);
        let faults = faults() - before;
        sync(&mapped);
        expect(on_disk(), vec![value; PAGES], "what the disk has");
        faults < PAGES as u64 / 8
    });
    expect(is_cheap, true, "stores in order take few faults");

    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over.load(Ordering::Relaxed) {
                must(file.sync_data(), "fdatasync");
            }
        });
        for value in 20..40 {
            store(value);
            sync(&mapped);
            expect(on_disk(), vec![value; PAGES], "what the disk has");
        }
        is_over.store(true, Ordering::Relaxed);
    });

    for page in [0, 15, 16, 17, 64, 100, 128, PAGES - 1] {
        store(50);
        sync(&mapped);
        let before = modified(&file);
        // Longer than a tick, which is how exact the times are.
        thread::sleep(Duration::from_millis(20));
        mapped.set(page, 51);
        let is_later = modified(&file) > before;
        expect(
            is_later,
            true,
            &format!("a store to page {page} sets mtime"),
        );
    }
    must(fs::remove_file(PATH), "remove");
}
