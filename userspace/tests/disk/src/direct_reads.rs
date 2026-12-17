//! How fast the disk answers reads that bypass the page cache, all of
//! `/fixtures/random` with `O_DIRECT`: 1 MiB after another by one thread,
//! and 4 KiB at random by one thread and by four. Prints the rates as
//! `bench` lines on the console, for the `fsbench` boot.

use cases::aio::{Context, Iocb, PREAD};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::AsRawFd;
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
    for depth in [1, 32] {
        let rate = random_aio(file.as_raw_fd(), depth);
        lines += &format!("bench direct_random_read_4kib_qd{depth} {rate:.0} reads/s\n");
    }
    let output = must(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(O_DIRECT)
            .open("/direct-write"),
        "creating output",
    );
    let start = Instant::now();
    for offset in (0..RANDOM_BYTES).step_by(MIB) {
        must(output.write_all_at(&buffer, offset), "a direct write");
    }
    let rate = RANDOM_BYTES as f64 / MIB as f64 / start.elapsed().as_secs_f64();
    lines += &format!("bench direct_write_1mib {rate:.0} MiB/s\n");
    must(output.sync_data(), "flushing output");
    must(std::fs::remove_file("/direct-write"), "removing output");
    must(
        console.write_all(lines.as_bytes()),
        "writing to the console",
    );
}

/// Replace completed reads in one io_submit, retaining one buffer per
/// outstanding request. Creation and destruction stay outside the timing.
fn random_aio(fd: i32, depth: usize) -> f64 {
    use cases::identity::must;
    let context = Context::new(depth as u32);
    let pages: Vec<_> = (0..depth).map(|_| Aligned::new(PAGE)).collect();
    let mut free: Vec<_> = (0..depth).collect();
    let mut batch = Vec::with_capacity(depth);
    let mut rng = Rng(1);
    let mut offsets = vec![0; depth];
    let mut sent = 0;
    let mut done = 0;
    let start = Instant::now();
    while done < READS {
        batch.clear();
        while sent < READS {
            let Some(slot) = free.pop() else {
                break;
            };
            let offset = rng.below(RANDOM_BYTES as usize / PAGE) * PAGE;
            offsets[slot] = offset as u64;
            batch.push(Iocb::new(PREAD, fd, slot as u64).with(
                pages[slot].as_ptr(),
                PAGE,
                offset as i64,
            ));
            sent += 1;
        }
        if !batch.is_empty()
            && must(context.submit(&mut batch), "io_submit") as usize != batch.len()
        {
            fail("short io_submit");
        }
        for event in must(context.events(1, depth, None), "io_getevents") {
            let slot = event.data as usize;
            if event.res != PAGE as i64 || pages[slot][0] != random_byte(offsets[slot]) {
                fail("bad direct AIO read");
            }
            free.push(slot);
            done += 1;
        }
    }
    let elapsed = start.elapsed();
    must(context.destroy(), "io_destroy");
    READS as f64 / elapsed.as_secs_f64()
}
