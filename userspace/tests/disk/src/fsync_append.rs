//! The latency of `fsync` after a 4 KiB append to an ext4 file, alone and
//! while another file holds 64 MiB of dirty data, which a per-file `fsync`
//! leaves in memory. Prints the median of each as a `bench` line on the
//! console, for the `fsbench` boot.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::time::{Duration, Instant};

use disk::written::{must, Rng, PAGE};

const DIR: &str = "/bench-fsync";
const APPENDS: usize = 100;
const OTHER: usize = 64 << 20;

/// The median time of a 4 KiB append and `fsync` of `file`.
fn appends(file: &mut File, rng: &mut Rng) -> Duration {
    let block = rng.bytes(PAGE);
    let mut times: Vec<Duration> = (0..APPENDS)
        .map(|_| {
            let start = Instant::now();
            must(file.write_all(&block), "appending");
            must(file.sync_all(), "fsync");
            start.elapsed()
        })
        .collect();
    times.sort();
    times[APPENDS / 2]
}

fn main() {
    let mut console = OpenOptions::new()
        .write(true)
        .open("/dev/console")
        .or_else(|_| OpenOptions::new().write(true).open("/dev/stderr"))
        .unwrap_or_else(|err| cases::fail(format!("no console: {err}")));
    let mut rng = Rng(0x0066_7379_6e63);
    must(fs::create_dir_all(DIR), "creating the directory");
    let path = format!("{DIR}/log");
    let mut log = must(
        OpenOptions::new().create(true).append(true).open(&path),
        "creating the log",
    );
    must(log.sync_all(), "fsync of the new log");
    must(
        File::open(DIR).and_then(|dir| dir.sync_all()),
        "fsync of the directory",
    );

    let alone = appends(&mut log, &mut rng);
    must(
        fs::write(format!("{DIR}/other"), rng.bytes(OTHER)),
        "writing the other file",
    );
    let beside = appends(&mut log, &mut rng);
    let size = must(fs::metadata(&path), "stat of the log").len();
    if size != (2 * APPENDS * PAGE) as u64 {
        cases::fail(format!("the log holds {size} bytes"));
    }
    for (name, time) in [
        ("fsync_append_4kib", alone),
        ("fsync_append_4kib_beside_64mib_dirty", beside),
    ] {
        let line = format!("bench {name} {} us\n", time.as_micros());
        must(console.write_all(line.as_bytes()), "writing to the console");
    }
    must(fs::remove_dir_all(DIR), "removing the directory");
    // SAFETY: a plain call.
    unsafe { sync() };
}

extern "C" {
    fn sync();
}
