//! What a fault on a mapping of a file brings into memory besides its page:
//! nothing after `MADV_RANDOM`, what is around it otherwise, and for a
//! program that goes through the file in order what comes next, so that few
//! of its faults wait for the disk.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::memory::{Region, MAP_SHARED, PROT_READ};
use disk::written::{must, PAGE};
use disk::{random_byte, RANDOM_PATH};

/// What `mincore` looks at: the file's first pages.
const FEW: usize = 32;
const MANY: usize = 4096;

const MADV_RANDOM: i32 = 1;

fn main() {
    let region = cold(FEW);
    if let Err(errno) = region.advise(0..FEW, MADV_RANDOM) {
        fail(format!("MADV_RANDOM failed with {errno}"));
    }
    touch(&region, 9);
    // Long enough for a read that nobody waits for.
    thread::sleep(Duration::from_millis(50));
    let alone: Vec<bool> = (0..FEW).map(|page| page == 9).collect();
    if resident(&region) != alone {
        fail("a fault after MADV_RANDOM read more than its page");
    }
    drop(region);

    let region = cold(FEW);
    touch(&region, 9);
    let start = Instant::now();
    while !resident(&region).iter().all(|&page| page) {
        if start.elapsed() > Duration::from_secs(10) {
            fail("the pages around a fault stay on the disk");
        }
        thread::sleep(Duration::from_millis(1));
    }
    drop(region);

    let region = cold(MANY);
    let before = major_faults();
    (0..MANY).for_each(|page| touch(&region, page));
    let waits = major_faults() - before;
    if waits > 40 {
        fail(format!(
            "{waits} faults waited for the disk in {MANY} pages"
        ));
    }
}

/// The first `pages` pages of the fixture, none of them in memory.
fn cold(pages: usize) -> Region {
    must(
        fs::write("/proc/sys/vm/drop_caches", "3"),
        "dropping caches",
    );
    let file = must(File::open(RANDOM_PATH), "opening the fixture");
    let region = Region::map(pages, PROT_READ, MAP_SHARED, file.as_raw_fd())
        .unwrap_or_else(|errno| fail(format!("mmap failed with {errno}")));
    if pages <= FEW && resident(&region).contains(&true) {
        fail("drop_caches left pages of the fixture in memory");
    }
    region
}

fn touch(region: &Region, page: usize) {
    if region.get(page) != random_byte((page * PAGE) as u64) {
        fail(format!("page {page} is not the fixture's"));
    }
}

fn resident(region: &Region) -> Vec<bool> {
    let pages = region.resident();
    pages.unwrap_or_else(|errno| fail(format!("mincore failed with {errno}")))
}

/// The faults of this process that waited for a disk, `majflt`.
fn major_faults() -> u64 {
    let stat = must(fs::read_to_string("/proc/self/stat"), "reading stat");
    let fields = stat.rsplit(')').next().unwrap_or_default();
    let field = fields.split_whitespace().nth(9);
    let number = field.and_then(|field| field.parse().ok());
    number.unwrap_or_else(|| fail(format!("no majflt in {stat:?}")))
}
