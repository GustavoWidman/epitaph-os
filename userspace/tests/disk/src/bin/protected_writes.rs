//! Stores through a shared mapping of a file that `mprotect` made writable
//! reach the disk: with pages that were mapped for reading only, and with
//! pages that a write-back had cleaned since the last store.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};

use cases::identity::{expect, must};
use cases::memory::{Region, MAP_SHARED, PAGE, PROT_READ, PROT_RW};
use cases::raw::{call, Sys};
use disk::device::{Aligned, O_DIRECT};

const PAGES: usize = 4;
const PATH: &str = "/protected-writes";
/// `MS_SYNC`
const SYNC: u64 = 4;

/// The first byte of each page of the file, as the disk has it.
fn on_disk() -> Vec<u8> {
    let mut options = OpenOptions::new();
    let file = must(options.read(true).custom_flags(O_DIRECT).open(PATH), "open");
    let mut bytes = Aligned::new(PAGES * PAGE);
    must(file.read_exact_at(&mut bytes, 0), "read past the cache");
    bytes.iter().step_by(PAGE).copied().collect()
}

fn store(mapped: &Region, value: u8) {
    for page in 0..PAGES {
        mapped.set(page, value);
    }
    let args = [mapped.at as u64, (PAGES * PAGE) as u64, SYNC];
    expect(call(Sys::msync, args), Ok(0), "msync");
    expect(on_disk(), vec![value; PAGES], "what the disk has");
}

fn main() {
    must(fs::write(PATH, [1; PAGES * PAGE]), "write");
    let mut options = OpenOptions::new();
    let file: File = must(options.read(true).write(true).open(PATH), "open");
    must(file.sync_all(), "fsync");
    let mapped = Region::map(PAGES, PROT_READ, MAP_SHARED, file.as_raw_fd());
    let mapped = must(mapped, "map");
    expect(mapped.first_bytes(), vec![1; PAGES], "the file");
    mapped.protect(0..PAGES, PROT_RW);
    store(&mapped, 2);
    mapped.protect(0..PAGES, PROT_RW);
    store(&mapped, 3);
    mapped.protect(0..PAGES, PROT_READ);
    mapped.protect(0..PAGES, PROT_RW);
    store(&mapped, 4);
    must(fs::remove_file(PATH), "remove");
}
