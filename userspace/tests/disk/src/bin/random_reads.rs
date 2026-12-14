//! Random 4 KiB reads of `/fixtures/random` from a cold page cache, by four
//! threads at once: each read holds the fixture's words at its ends. The
//! rate prints as `bench disk_random_read_4k <reads> reads/s` to
//! /dev/console, where it lands in the boot's log on any kernel; it is not
//! judged.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::Instant;

use cases::fail;
use disk::{random_byte, RANDOM_BYTES, RANDOM_PATH};

const THREADS: u64 = 4;
const READS_PER_THREAD: u64 = 500;
const BLOCK: u64 = 4096;

fn main() {
    if let Err(err) = fs::write("/proc/sys/vm/drop_caches", "3") {
        fail(format!("cannot drop the page cache: {err}"));
    }
    let file = File::open(RANDOM_PATH)
        .unwrap_or_else(|err| fail(format!("cannot open {RANDOM_PATH}: {err}")));
    let start = Instant::now();
    thread::scope(|scope| {
        for seed in 1..=THREADS {
            let file = &file;
            scope.spawn(move || {
                let mut state = seed * 0x9e37_79b9_7f4a_7c15;
                let mut block = [0u8; BLOCK as usize];
                for _ in 0..READS_PER_THREAD {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let offset = state % (RANDOM_BYTES / BLOCK) * BLOCK;
                    file.read_exact_at(&mut block, offset)
                        .unwrap_or_else(|err| fail(format!("read at {offset} failed: {err}")));
                    // The first and last words: checking every byte would
                    // time the check more than the read.
                    if (0..8)
                        .chain(BLOCK - 8..BLOCK)
                        .any(|i| block[i as usize] != random_byte(offset + i))
                    {
                        fail(format!("the 4 KiB at {offset} are not the fixture's"));
                    }
                }
            });
        }
    });
    let elapsed = start.elapsed();
    let rate = (THREADS * READS_PER_THREAD) as f64 / elapsed.as_secs_f64();
    let line = format!("bench disk_random_read_4k {rate:.0} reads/s\n");
    match OpenOptions::new().write(true).open("/dev/console") {
        Ok(mut console) => {
            let _ = console.write_all(line.as_bytes());
        }
        Err(_) => eprint!("{line}"),
    }
}
