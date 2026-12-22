//! Reads of 4 KiB from the disk with `O_DIRECT`, one at a time and 32 to a call,
//! through `io_submit` and through a ring. Printed as lines `bench <name>
//! <value> us`, each the median time per read of all rounds. The numbers are not
//! judged; every read must be whole.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::time::Instant;

use cases::aio::{Context, Iocb, PREAD};
use cases::bench;
use cases::identity::{expect, must};
use cases::uring::{setup, Op, Ring, Sqe};
use disk::device::{Aligned, O_DIRECT};

const BLOCK: usize = 4096;
const BLOCKS: usize = 1024;
const BATCH: usize = 32;
const ROUNDS: usize = 2001;
const PATH: &str = "/bench-direct-reads";

/// The median of what `round` takes, in microseconds for each of `batch`.
fn median(batch: usize, mut round: impl FnMut(usize)) -> f64 {
    let mut each: Vec<f64> = (0..ROUNDS)
        .map(|at| {
            let start = Instant::now();
            round(at * batch);
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    each.sort_by(f64::total_cmp);
    each[ROUNDS / 2] / batch as f64
}

fn main() {
    let mut report = bench::report();
    must(fs::write(PATH, vec![1u8; BLOCKS * BLOCK]), "write");
    must(must(File::open(PATH), "open").sync_all(), "fsync");
    let mut options = OpenOptions::new();
    let options = options.read(true).custom_flags(O_DIRECT);
    let file = must(options.open(PATH), "open with O_DIRECT");
    let buf = Aligned::new(BATCH * BLOCK);
    let to = |at: usize| buf.as_ptr().wrapping_add(at % BATCH * BLOCK);
    let from = |at: usize| at * 7 % BLOCKS * BLOCK;
    for batch in [1, BATCH] {
        let context = Context::new(BATCH as u32);
        let through_aio = median(batch, |first| {
            let read = |at: usize| {
                let read = Iocb::new(PREAD, file.as_raw_fd(), at as u64);
                read.with(to(at), BLOCK, from(at) as i64)
            };
            let mut reads: Vec<Iocb> = (first..first + batch).map(read).collect();
            expect(context.submit(&mut reads), Ok(batch as u64), "io_submit");
            let results = context.results(batch);
            let is_whole = results.iter().all(|result| result.1 == BLOCK as i64);
            expect(is_whole, true, "every read is whole");
        });
        must(context.destroy(), "io_destroy");
        report(&format!("direct_read_aio_batch_{batch}"), through_aio, "us");
        let ring = Ring::with(BATCH as u32, setup::SINGLE_ISSUER);
        let through_ring = median(batch, |first| {
            for at in first..first + batch {
                let read = Sqe::new(Op::READ, at as u64).on(&file);
                ring.push(read.at(to(at) as u64, BLOCK as u32).off(from(at) as u64));
            }
            expect(ring.submit(), Ok(batch as u32), "io_uring_enter");
            let results = ring.collect(batch);
            let is_whole = results.iter().all(|cqe| cqe.res == BLOCK as i32);
            expect(is_whole, true, "every read is whole");
        });
        let name = format!("direct_read_ring_batch_{batch}");
        report(&name, through_ring, "us");
    }
    must(fs::remove_file(PATH), "remove");
}
