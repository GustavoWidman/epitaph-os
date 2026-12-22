//! `sync` sends a large file to the disk in pieces, each flushed before the
//! next, so that an `fsync` beside it never waits for much of it, as a flush
//! makes everything durable that the disk has taken. The pieces show in
//! `/proc/diskstats`. Linux sends no flush of its own. A file that a thread
//! overwrites without end does not keep `sync` from ending, nor from writing
//! the other files.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::turns::is_epitaph;
use disk::device;
use disk::written::must;

const LARGE: &str = "/writeback-large";
const SMALL: &str = "/writeback-small";
const MIB: usize = 1 << 20;
const LARGE_MIB: usize = 96;
/// The most MiB that the disk may get without a flush: a piece is 8, and one
/// may land between the two looks at the counters around a flush.
const LIMIT: u64 = 24;
const TRIES: usize = 3;
const PATIENCE: Duration = Duration::from_secs(60);

extern "C" {
    fn sync();
}

fn sync_all() {
    // SAFETY: a plain call.
    unsafe { sync() }
}

fn write_large(file: &File, byte: u8, over: &AtomicBool) {
    let data = vec![byte; MIB];
    for at in 0..LARGE_MIB {
        if over.load(Ordering::Relaxed) {
            return;
        }
        must(file.write_all_at(&data, (at * MIB) as u64), "writing");
    }
}

/// The most MiB the disk got between two flushes while `run` ran.
fn most_unflushed(run: impl FnOnce()) -> u64 {
    let disk = device::whole(device::of("/"));
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let mut last = device::counters(disk);
            let mut most = 0;
            while !over.load(Ordering::Relaxed) {
                let now = device::counters(disk);
                if now.flushes != last.flushes {
                    last = now;
                }
                most = most.max(now.write_sectors - last.write_sectors);
            }
            most
        });
        run();
        over.store(true, Ordering::Relaxed);
        watcher.join().expect("the watcher ends") >> 11
    })
}

fn pieces(file: &File) {
    let never = AtomicBool::new(false);
    let mut seen = Vec::new();
    for round in 0..TRIES {
        sync_all();
        write_large(file, round as u8, &never);
        seen.push(most_unflushed(sync_all));
        if seen[round] <= LIMIT {
            return;
        }
    }
    fail(format!(
        "sync sent {seen:?} MiB with no flush between, at most {LIMIT} expected"
    ));
}

fn endless(file: &File) {
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            for byte in (0..=u8::MAX).cycle() {
                if over.load(Ordering::Relaxed) {
                    return;
                }
                write_large(file, byte, &over);
            }
        });
        let (done, is_done) = mpsc::channel();
        scope.spawn(move || {
            for round in 0..TRIES {
                must(fs::write(SMALL, [round as u8; 100]), "writing the other");
                sync_all();
            }
            let _ = done.send(());
        });
        if is_done.recv_timeout(PATIENCE).is_err() {
            fail("sync did not end beside a thread that writes without end");
        }
        over.store(true, Ordering::Relaxed);
    });
}

fn main() {
    let mut file = must(File::create(LARGE), "creating");
    must(file.write_all(b"large"), "writing");
    if is_epitaph() {
        pieces(&file);
    }
    endless(&file);
    must(fs::remove_file(LARGE), "removing");
    must(fs::remove_file(SMALL), "removing");
}
