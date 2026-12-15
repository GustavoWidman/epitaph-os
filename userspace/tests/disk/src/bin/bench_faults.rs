//! Pages of a mapping of `/fixtures/random` touched from a cold page cache,
//! in several orders. Each order prints how long a touch takes and how many
//! pages the disk read for one, as lines `bench <name> <value> <unit>` on
//! /dev/console, where they land in the boot's log on any kernel. The numbers
//! are not judged; each page must hold the fixture's bytes.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::time::Instant;

use cases::bench;
use cases::fail;
use cases::memory::{Region, MAP_SHARED, PROT_READ};
use disk::device;
use disk::written::{must, Rng, PAGE};
use disk::{random_byte, RANDOM_BYTES, RANDOM_PATH};

const PAGES: usize = RANDOM_BYTES as usize / PAGE;

const MADV_NORMAL: i32 = 0;
const MADV_RANDOM: i32 = 1;
const MADV_SEQUENTIAL: i32 = 2;

fn main() {
    let mut report = bench::report();
    let disk = device::of(RANDOM_PATH);
    let mut rng = Rng(7);
    let in_order: Vec<usize> = (0..PAGES).collect();
    let scattered: Vec<usize> = (0..2000).map(|_| rng.below(PAGES)).collect();
    // Eight pages near each other, then eight somewhere else.
    let clustered: Vec<usize> = (0..250)
        .flat_map(|_| {
            let near = rng.below(PAGES - 64);
            [(); 8].map(|()| near + rng.below(64))
        })
        .collect();
    // Every page once, by four readers that take turns.
    let by_four: Vec<usize> = (0..PAGES / 4)
        .flat_map(|page| [0, 1, 2, 3].map(|reader| reader * (PAGES / 4) + page))
        .collect();
    let orders = [
        ("in_order", MADV_NORMAL, &in_order),
        ("in_order_advised", MADV_SEQUENTIAL, &in_order),
        ("in_order_by_four", MADV_NORMAL, &by_four),
        ("clustered", MADV_NORMAL, &clustered),
        ("scattered", MADV_NORMAL, &scattered),
        ("scattered_advised", MADV_RANDOM, &scattered),
    ];
    for (name, advice, order) in orders {
        must(
            fs::write("/proc/sys/vm/drop_caches", "3"),
            "dropping caches",
        );
        let file = must(File::open(RANDOM_PATH), "opening the fixture");
        let region = Region::map(PAGES, PROT_READ, MAP_SHARED, file.as_raw_fd())
            .unwrap_or_else(|errno| fail(format!("mmap failed with {errno}")));
        if let Err(errno) = region.advise(0..PAGES, advice) {
            fail(format!("madvise {advice} failed with {errno}"));
        }
        let before = device::counters(disk).read_sectors;
        let start = Instant::now();
        for &page in order {
            if region.get(page) != random_byte((page * PAGE) as u64) {
                fail(format!("{name}: page {page} is not the fixture's"));
            }
        }
        let micros = start.elapsed().as_secs_f64() * 1e6;
        let sectors = device::counters(disk).read_sectors - before;
        let touches = order.len() as f64;
        report(&format!("fault_{name}"), micros / touches, "us");
        let pages = sectors as f64 * 512.0 / PAGE as f64;
        report(&format!("fault_{name}_reads"), pages / touches, "pages");
    }
}
