//! What it costs to take pages of files back from a group: a stream through a
//! group that may keep little of it in memory, and `memory.reclaim` of pages
//! that nobody uses. The file is one hole, so that no disk is waited for.
//! Each prints its median as a line `bench <name> <value> ns` for a page on
//! /dev/console. The numbers are not judged.

use std::fs::{self, File};
use std::io::Read;
use std::time::Instant;

use cases::groups::{spawn_in, Group};
use cases::identity::{expect, must};
use cases::{bench, sys};

const PATH: &str = "/hole";
const M: u64 = 1 << 20;
const PAGE: u64 = 4096;
const STREAM: u64 = 512 * M;
const LIMIT: u64 = 16 * M;
const KEPT: u64 = 64 * M;
const STREAMS: usize = 7;
const RECLAIMS: usize = 21;

/// Reads the first `length` bytes in a process of `group`, and returns the
/// time it took in ns.
fn read_in(group: &Group, length: u64) -> f64 {
    let start = Instant::now();
    let child = spawn_in(group, || {
        let mut file = must(File::open(PATH), "open");
        let mut piece = vec![0; 128 << 10];
        for _ in 0..length / piece.len() as u64 {
            must(file.read_exact(&mut piece), "read");
        }
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the reader");
    start.elapsed().as_secs_f64() * 1e9
}

fn median(mut times: Vec<f64>) -> f64 {
    times.sort_by(f64::total_cmp);
    times[times.len() / 2]
}

fn main() {
    let mut report = bench::report();
    must(
        File::create(PATH).and_then(|file| file.set_len(STREAM)),
        "a file that is a hole",
    );
    let small = Group::new("stream", "+memory");
    small.set("memory.max", LIMIT);
    read_in(&small, STREAM);
    let streams = (0..STREAMS).map(|_| read_in(&small, STREAM) / (STREAM / PAGE) as f64);
    report("group_stream_page", median(streams.collect()), "ns");
    drop(small);

    let group = Group::new("reclaim", "+memory");
    let reclaims = (0..RECLAIMS).map(|_| {
        read_in(&group, KEPT);
        let files = || group.number("memory.stat", "file ");
        let before = files();
        let start = Instant::now();
        // It may find less than all of it.
        let _ = group.write("memory.reclaim", KEPT);
        let took = start.elapsed().as_secs_f64() * 1e9;
        let gone = before.saturating_sub(files()) / PAGE;
        expect(gone > KEPT / PAGE / 2, true, "what memory.reclaim took");
        took / gone as f64
    });
    report("group_reclaim_page", median(reclaims.collect()), "ns");
    must(fs::remove_file(PATH), "remove");
}
