//! What the kernel keeps of files that were looked at counts as memory that
//! programs can have, and `/proc/sys/fs` says how many files that is.

use std::fs::{self, File};

use cases::fail;
use cases::identity::must;
use cases::memory::{available, meminfo};
use cases::raw::{call, Sys};
use disk::many::Many;

const DIR: &str = "/cached-files";
/// Many more than the names that Epitaph keeps at hand, whose files count as in
/// use.
const FILES: usize = 30_000;
/// How many of them are open at once.
const OPEN: usize = 5000;
const RLIMIT_NOFILE: u64 = 7;

/// The numbers in the file `name` of `/proc/sys/fs`.
fn state(name: &str) -> Vec<u64> {
    let text = must(fs::read_to_string(format!("/proc/sys/fs/{name}")), name);
    let numbers = text.split_whitespace().map(str::parse);
    must(numbers.collect(), name)
}

fn inodes() -> u64 {
    state("inode-nr")[0]
}

/// Has the kernel forget every file that nothing uses.
fn forget() {
    must(call(Sys::sync, [0; 0]), "sync");
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");
}

/// Files that were looked at take memory, and leave it available.
fn stay_available(files: &Many) {
    let before = inodes();
    let [free, left, slabs] = [meminfo("MemFree"), available(), meminfo("SReclaimable")];
    files.look_at_all();
    let known = inodes().saturating_sub(before);
    let [free, left] = [
        free.saturating_sub(meminfo("MemFree")),
        left.saturating_sub(available()),
    ];
    let slabs = meminfo("SReclaimable").saturating_sub(slabs);
    println!(
        "{known} inodes of {FILES} files: MemFree -{free} kB, MemAvailable -{left}, SReclaimable +{slabs}"
    );
    if known < FILES as u64 * 9 / 10 {
        fail(format!("{known} inodes for {FILES} files"));
    }
    if slabs < FILES as u64 / 4 {
        fail(format!("SReclaimable grew by {slabs} kB"));
    }
    // Linux leaves half of it out in small machines.
    let available = free.saturating_sub(left);
    if available < slabs / 3 {
        fail(format!(
            "{slabs} kB can go, and {available} of them count as available"
        ));
    }
}

/// An open file is not among those that nobody uses. All were looked at.
fn open_ones_are_in_use(files: &Many) {
    let limit = [OPEN as u64 + 100; 2];
    let args = [0, RLIMIT_NOFILE, limit.as_ptr() as u64, 0];
    must(call(Sys::prlimit64, args), "prlimit");
    let open: Vec<File> = (0..OPEN)
        .map(|number| must(File::open(files.path(number)), "open"))
        .collect();
    let [all, unused] = state("inode-nr")[..] else {
        fail("inode-nr does not have two numbers");
    };
    println!("{all} inodes, {unused} unused, with {OPEN} files open");
    if unused + OPEN as u64 > all {
        fail(format!(
            "{unused} of {all} inodes are unused, and {OPEN} open"
        ));
    }
    let names = state("dentry-state");
    if names.len() != 6 || names[0] < OPEN as u64 {
        fail(format!(
            "dentry-state says {names:?} with {OPEN} files open"
        ));
    }
    if state("inode-state").len() != 7 {
        fail("inode-state does not have seven numbers");
    }
    drop(open);
}

fn main() {
    let files = Many::make(DIR, FILES);
    forget();
    let before = inodes();
    stay_available(&files);
    open_ones_are_in_use(&files);
    forget();
    let stay = inodes().saturating_sub(before);
    if stay > FILES as u64 / 10 {
        fail(format!("{stay} inodes stay though nothing uses them"));
    }
    files.remove();
    forget();
}
