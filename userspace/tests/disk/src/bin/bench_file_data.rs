//! Reads and writes of the data of a file on ext4: of pages in the cache,
//! over data that then goes to the disk, from the disk, and from one file to
//! another. Each case runs in a thread with its name, which a profile shows.
//! Printed as `bench file_<name> <value> <unit>`. The numbers are not judged.

use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::thread;
use std::time::Instant;

use cases::bench::{self, least_micros_per};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use disk::device::{Aligned, O_DIRECT};

const PAGE: usize = 4096;
const MIB: usize = 1 << 20;
const LARGE: usize = 128 * MIB;
const PATH: &str = "/bench-file-data";
const O_SYNC: i32 = 0o4010000;
const COPY: &str = "/bench-file-data-copy";

/// The median of what `round` says it took, in `rounds` of them.
fn median(rounds: usize, mut round: impl FnMut() -> f64) -> f64 {
    let mut each: Vec<f64> = (0..rounds).map(|_| round()).collect();
    each.sort_by(f64::total_cmp);
    each[rounds / 2]
}

/// Microseconds that `work` takes.
fn micros(work: impl FnOnce()) -> f64 {
    let start = Instant::now();
    work();
    start.elapsed().as_secs_f64() * 1e6
}

fn forget_pages() {
    must(fs::write("/proc/sys/vm/drop_caches", "1"), "drop_caches");
}

/// Reads all of `file`, 1 MiB at a time.
fn read_through(file: &File, buf: &mut [u8]) {
    for at in (0..LARGE).step_by(MIB) {
        must(file.read_exact_at(buf, at as u64), PATH);
    }
}

/// Copies the first `len` bytes of `from` over those of `to`.
fn copy(from: &File, to: &File, len: usize) {
    let (mut source, mut target) = (0_u64, 0_u64);
    while source < len as u64 {
        let args = [
            from.as_raw_fd() as u64,
            &raw mut source as u64,
            to.as_raw_fd() as u64,
            &raw mut target as u64,
            len as u64 - source,
            0,
        ];
        let copied = must(call(Sys::copy_file_range, args), "copy_file_range");
        expect(copied > 0, true, "copy_file_range goes on");
    }
}

fn main() {
    let mut report = bench::report();
    let mut time = |name: &str, unit: &str, work: &mut (dyn FnMut() -> f64 + Send)| {
        let value = thread::scope(|scope| {
            let named = thread::Builder::new().name(name.into());
            let spawned: io::Result<_> = named.spawn_scoped(scope, work);
            must(spawned, "spawn").join().expect("a thread that ends")
        });
        report(&format!("file_{name}"), value, unit);
    };
    let whole = vec![b'x'; LARGE];
    must(fs::write(PATH, &whole), PATH);
    let file = must(File::options().read(true).write(true).open(PATH), PATH);
    must(file.sync_all(), "fsync");
    let small = &mut vec![0; PAGE];
    let large = &mut vec![0; MIB];

    time("read_4k", "ns", &mut || {
        least_micros_per(100_000, || must(file.read_exact_at(small, 0), PATH)) * 1e3
    });
    time("write_4k", "ns", &mut || {
        least_micros_per(100_000, || must(file.write_all_at(small, 0), PATH)) * 1e3
    });
    time("read_1m", "us", &mut || {
        least_micros_per(1000, || must(file.read_exact_at(large, 0), PATH))
    });
    time("write_1m", "us", &mut || {
        least_micros_per(1000, || must(file.write_all_at(large, 0), PATH))
    });
    must(file.sync_all(), "fsync");
    for (name, only_data) in [("write_fsync", false), ("write_fdatasync", true)] {
        time(name, "us", &mut || {
            median(2001, || {
                micros(|| {
                    must(file.write_all_at(small, 0), PATH);
                    let sync = if only_data {
                        file.sync_data()
                    } else {
                        file.sync_all()
                    };
                    must(sync, name);
                })
            })
        });
    }
    time("read_disk", "MiB/s", &mut || {
        let took = median(7, || {
            forget_pages();
            micros(|| read_through(&file, large))
        });
        (LARGE / MIB) as f64 / took * 1e6
    });
    let mut options = File::options();
    let direct = must(options.read(true).custom_flags(O_DIRECT).open(PATH), PATH);
    time("read_direct", "MiB/s", &mut || {
        let mut buf = Aligned::new(MIB);
        let took = median(7, || micros(|| read_through(&direct, &mut buf)));
        (LARGE / MIB) as f64 / took * 1e6
    });
    read_through(&file, large);
    let target = must(File::create(COPY), COPY);
    must(target.set_len(0), COPY);
    time("copy_new", "us", &mut || {
        median(5, || {
            must(target.set_len(0), COPY);
            must(target.sync_all(), "fsync");
            micros(|| copy(&file, &target, LARGE))
        })
    });
    time("copy_over", "us", &mut || {
        median(5, || micros(|| copy(&file, &target, LARGE)))
    });
    let mut options = File::options();
    let synced = must(options.write(true).custom_flags(O_SYNC).open(COPY), COPY);
    must(synced.sync_all(), "fsync");
    time("copy_synced_1m", "us", &mut || {
        median(51, || micros(|| copy(&file, &synced, MIB)))
    });
    must(fs::remove_file(COPY), COPY);
    must(fs::remove_file(PATH), PATH);
}
