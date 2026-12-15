//! What `mmap` and `munmap` cost with few and with many other mappings, in
//! nanoseconds. Each prints one line `bench <name> <value> <unit>` to
//! /dev/console, where it lands in the boot's log on any kernel. The numbers
//! are not judged: the test passes whenever it runs to the end.

use std::time::Instant;

use cases::bench::{self, least_micros_per};
use cases::memory::{Region, MAP_PRIVATE, MAP_SHARED};

const ROUNDS: u32 = 5000;

fn main() {
    let mut report = bench::report();
    let mut held: Vec<Region> = Vec::new();
    for others in [0, 100, 1000, 20_000] {
        let start = Instant::now();
        let new = others - held.len();
        for n in 0..new {
            // Neighbours of one kind would become one mapping.
            let sharing = [MAP_PRIVATE, MAP_SHARED][n % 2];
            held.push(Region::anonymous(1, sharing));
        }
        if new > 1000 {
            let nanos = start.elapsed().as_nanos() as f64 / new as f64;
            report(&format!("map_up_to_{others}"), nanos, "ns");
        }
        let nanos = least_micros_per(ROUNDS, || {
            drop(Region::anonymous(4, MAP_PRIVATE));
        }) * 1e3;
        report(&format!("map_unmap_with_{others}"), nanos, "ns");
        if others == 0 {
            continue;
        }
        // A free page between two of them, for what is as small.
        held.swap_remove(others / 2);
        let nanos = least_micros_per(ROUNDS, || {
            drop(Region::anonymous(1, MAP_PRIVATE));
        }) * 1e3;
        report(&format!("map_unmap_hole_with_{others}"), nanos, "ns");
    }
}
