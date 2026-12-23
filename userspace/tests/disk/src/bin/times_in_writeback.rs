//! A file's modification time while its data is on the way to the disk: `stat`
//! shows the time of the last write all along, and a time that a program sets
//! meanwhile, as one that unpacks an archive does, stays.

use std::fs::{self, File, FileTimes};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime};

use cases::fail;
use cases::identity::{expect, must};

const PATH: &str = "/times-in-writeback";
const SIZE: usize = 32 << 20;
const ROUNDS: u32 = 24;
/// Each round waits this much longer than the one before, so some of them
/// come in the middle of the writeback on a fast disk and on a slow one.
const STEP: Duration = Duration::from_micros(500);
/// 2001-09-09
const SET: i64 = 1_000_000_000;

fn time(file: &File) -> (i64, i64) {
    let stat = must(file.metadata(), "stat");
    (stat.mtime(), stat.mtime_nsec())
}

/// Writes the whole file, and runs `meanwhile` while another thread brings it
/// to the disk. That is given a function which says whether that is done.
fn write_back(file: &File, data: &[u8], meanwhile: impl FnOnce(&dyn Fn() -> bool)) {
    must(file.write_all_at(data, 0), "write");
    let done = AtomicBool::new(false);
    let synced = thread::scope(|scope| {
        let syncing = scope.spawn(|| {
            let synced = file.sync_all();
            done.store(true, Ordering::Release);
            synced
        });
        meanwhile(&|| done.load(Ordering::Acquire));
        syncing.join().expect("the thread that syncs")
    });
    must(synced, "fsync");
}

fn main() {
    let data = vec![1; SIZE];
    let file = must(File::create(PATH), "create");
    let set = SystemTime::UNIX_EPOCH + Duration::from_secs(SET as u64);
    for round in 0..ROUNDS {
        must(
            file.set_times(FileTimes::new().set_modified(set)),
            "set the time",
        );
        write_back(&file, &data, |done| {
            let written = time(&file);
            while !done() {
                let seen = time(&file);
                if seen < written {
                    fail(format!(
                        "round {round}: the time went from {written:?} back to {seen:?}"
                    ));
                }
            }
        });
        write_back(&file, &data, |_| {
            thread::sleep(STEP * round);
            must(
                file.set_times(FileTimes::new().set_modified(set)),
                "set the time",
            );
        });
        expect(time(&file), (SET, 0), "the time set in a writeback");
        must(file.sync_all(), "fsync");
        expect(time(&file), (SET, 0), "the time after another fsync");
    }
    must(fs::remove_file(PATH), "remove");
}
