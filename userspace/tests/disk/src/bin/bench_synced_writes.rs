//! 32 writes of 4 KiB with `O_DSYNC` through the page cache, to one file and to
//! a file each, submitted by one call: how long the call keeps its thread and
//! when the last write is on the disk, through a ring and through `io_submit`.
//! Printed as lines `bench <name> <value> us`, each the median of all rounds.
//! The numbers are not judged; every write must be whole.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::Instant;

use cases::aio::{Context, Iocb};
use cases::bench;
use cases::identity::{expect, must};
use cases::uring::{setup, Op, Ring, Sqe};

const BLOCK: usize = 4096;
const WRITES: usize = 32;
const ROUNDS: usize = 101;
const O_DSYNC: i32 = 0o10000;
/// `IOCB_CMD_PWRITE`
const PWRITE: u16 = 1;

fn path(at: usize) -> String {
    format!("/bench-synced-{at}")
}

/// `count` files with their blocks on the disk.
fn files(count: usize) -> Vec<File> {
    let make = |at| {
        let mut options = OpenOptions::new();
        let options = options.write(true).create(true).custom_flags(O_DSYNC);
        let mut file = must(options.open(path(at)), "open");
        must(file.write_all(&vec![1; WRITES * BLOCK]), "fill");
        must(file.sync_all(), "fsync");
        file
    };
    (0..count).map(make).collect()
}

/// The medians of what `round` returns: microseconds until the call was
/// back, and until every write was done.
fn medians(mut round: impl FnMut() -> [f64; 2]) -> [f64; 2] {
    let rounds: Vec<[f64; 2]> = (0..ROUNDS).map(|_| round()).collect();
    [0, 1].map(|which| {
        let mut each: Vec<f64> = rounds.iter().map(|round| round[which]).collect();
        each.sort_by(f64::total_cmp);
        each[ROUNDS / 2]
    })
}

fn main() {
    let mut report = bench::report();
    let buf = vec![2u8; BLOCK];
    for (kind, count) in [("one_file", 1), ("files", WRITES)] {
        let files = files(count);
        let ring = Ring::with(WRITES as u32, setup::SINGLE_ISSUER);
        let through_ring = medians(|| {
            for at in 0..WRITES {
                let write = Sqe::new(Op::WRITE, at as u64).on(&files[at % count]);
                ring.push(write.from(&buf).off((at * BLOCK) as u64));
            }
            let start = Instant::now();
            expect(ring.submit(), Ok(WRITES as u32), "io_uring_enter");
            let back = start.elapsed().as_secs_f64() * 1e6;
            let results = ring.collect(WRITES);
            let done = start.elapsed().as_secs_f64() * 1e6;
            let whole = results.iter().all(|cqe| cqe.res == BLOCK as i32);
            expect(whole, true, "every write is whole");
            [back, done]
        });
        let context = Context::new(WRITES as u32);
        let through_aio = medians(|| {
            let write = |at: usize| {
                let fd = files[at % count].as_raw_fd();
                Iocb::new(PWRITE, fd, at as u64).with(buf.as_ptr(), BLOCK, (at * BLOCK) as i64)
            };
            let mut iocbs: Vec<Iocb> = (0..WRITES).map(write).collect();
            let start = Instant::now();
            expect(context.submit(&mut iocbs), Ok(WRITES as u64), "io_submit");
            let back = start.elapsed().as_secs_f64() * 1e6;
            let results = context.results(WRITES);
            let done = start.elapsed().as_secs_f64() * 1e6;
            let whole = results.iter().all(|&(_, res)| res == BLOCK as i64);
            expect(whole, true, "every write is whole");
            [back, done]
        });
        for (way, [back, done]) in [("ring", through_ring), ("aio", through_aio)] {
            report(&format!("synced_writes_{kind}_{way}_call"), back, "us");
            report(&format!("synced_writes_{kind}_{way}_done"), done, "us");
        }
        for at in 0..count {
            must(fs::remove_file(path(at)), "remove");
        }
    }
}
