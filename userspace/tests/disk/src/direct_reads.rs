//! How fast the disk answers reads that bypass the page cache, all of
//! `/fixtures/random` with `O_DIRECT`: 1 MiB after another by one thread,
//! and 4 KiB at random by one thread and by four. Prints the rates as
//! `bench` lines on the console, for the `fsbench` boot.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::thread;
use std::time::Instant;

use cases::fail;
use disk::device::{Aligned, O_DIRECT};
use disk::written::{must, Rng, PAGE};
use disk::{random_byte, RANDOM_BYTES, RANDOM_PATH};

const MIB: usize = 1 << 20;
/// The random reads of each thread.
const READS: usize = 5000;

fn main() {
    let mut console = OpenOptions::new()
        .write(true)
        .open("/dev/console")
        .or_else(|_| OpenOptions::new().write(true).open("/dev/stderr"))
        .unwrap_or_else(|err| fail(format!("no console: {err}")));
    let file = must(
        OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECT)
            .open(RANDOM_PATH),
        "opening the fixture with O_DIRECT",
    );
    // A read into `buffer` at `offset`, with its first byte checked.
    let read = |buffer: &mut [u8], offset: u64| {
        must(file.read_exact_at(buffer, offset), "a direct read");
        if buffer[0] != random_byte(offset) {
            fail(format!("the bytes at {offset} are not the fixture's"));
        }
    };

    let mut buffer = Aligned::new(MIB);
    let start = Instant::now();
    for offset in (0..RANDOM_BYTES).step_by(MIB) {
        read(&mut buffer, offset);
    }
    let rate = RANDOM_BYTES as f64 / MIB as f64 / start.elapsed().as_secs_f64();
    let mut lines = format!("bench direct_read_1mib {rate:.0} MiB/s\n");

    for threads in [1, 4] {
        let start = Instant::now();
        thread::scope(|scope| {
            for seed in 1..=threads {
                let read = &read;
                scope.spawn(move || {
                    let mut rng = Rng(seed);
                    let mut page = Aligned::new(PAGE);
                    for _ in 0..READS {
                        let index = rng.below(RANDOM_BYTES as usize / PAGE);
                        read(&mut page, (index * PAGE) as u64);
                    }
                });
            }
        });
        let rate = (threads as usize * READS) as f64 / start.elapsed().as_secs_f64();
        lines += &format!("bench direct_random_read_4kib_threads_{threads} {rate:.0} reads/s\n");
    }
    must(
        console.write_all(lines.as_bytes()),
        "writing to the console",
    );
}
