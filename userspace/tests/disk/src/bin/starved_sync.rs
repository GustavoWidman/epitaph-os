//! Processes of a group whose `cpu.max` leaves it hardly any time write and
//! sync files. The group runs out of time in the midst of an `fsync` too,
//! where one of them holds what every other `fsync` of the filesystem or of
//! the same file needs. So it may stop only after that: nobody outside waits
//! for its next period.

use std::fs::{self, File};
use std::io::Write;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::groups::{spawn_in, Group};
use cases::identity::must;
use cases::supervise::{end_with_parent, until};

const DIR: &str = "/starved-sync";
const QUOTA_US: u64 = 1000;
/// The longest there is.
const PERIOD: Duration = Duration::from_secs(1);
/// They share the time of the group, so one that stops in an `fsync` needs
/// many periods to finish it.
const WRITERS: usize = 8;
const SMALL_FILES: usize = 16;
/// How long the group has all the time it wants before it has to stop, and
/// then to do so.
const AT_WORK: Duration = Duration::from_millis(20);
/// How long the group is watched.
const WATCHED: Duration = Duration::from_secs(4);
/// How long an `fsync` outside may take. A busy host can hold one up for some
/// tenths of a second, but not for several periods.
const MOST: Duration = Duration::from_secs(3);

fn main() {
    let group = Group::new("starved", "+cpu");
    for writer in 0..WRITERS {
        must_io(fs::create_dir_all(format!("{DIR}/{writer}")), "mkdir");
        spawn_in(&group, || {
            end_with_parent();
            loop {
                write_and_sync(writer);
            }
        });
    }
    for writer in 0..WRITERS {
        let is_there = || fs::exists(large(writer)).unwrap_or(false);
        until("the group writes", is_there);
    }
    let (mut worst, mut of) = (Duration::ZERO, "");
    let start = Instant::now();
    let mut rounds = 0;
    loop {
        // All of them are at work, and then they stop wherever they are.
        group.set("cpu.max", "max");
        thread::sleep(AT_WORK);
        group.set("cpu.max", format!("{QUOTA_US} {}", PERIOD.as_micros()));
        thread::sleep(AT_WORK);
        let begin = Instant::now();
        let path = format!("{DIR}/small-{rounds}");
        sync_new(&path, &[1; 4096]);
        let own = begin.elapsed();
        must_io(fs::remove_file(&path), "unlink");
        if own > worst {
            (worst, of) = (own, "a new file");
        }
        for writer in 0..WRITERS {
            let theirs = must_io(File::open(large(writer)), "open");
            let begin = Instant::now();
            must_io(theirs.sync_all(), "fsync of a file of the group");
            if begin.elapsed() > worst {
                (worst, of) = (begin.elapsed(), "a file of the group");
            }
        }
        rounds += 1;
        if start.elapsed() >= WATCHED {
            break;
        }
    }
    until("the group stops", || {
        group.number("cpu.stat", "nr_throttled ") > 0
    });
    // Those that are killed need time of the group to end.
    group.set("cpu.max", "max");
    drop(group);
    must_io(fs::remove_dir_all(DIR), "rm -r");
    println!("starved_sync: worst fsync {worst:?}, of {of}, in {rounds} rounds");
    if worst >= MOST {
        fail(format!(
            "an fsync of {of} took {worst:?} beside a group without time"
        ));
    }
}

fn large(writer: usize) -> String {
    format!("{DIR}/{writer}/large")
}

/// What each of the group does: a lot of metadata and data for each `fsync`.
fn write_and_sync(writer: usize) {
    for number in 0..SMALL_FILES {
        let path = format!("{DIR}/{writer}/{number}");
        let _ = fs::remove_file(&path);
        must_io(fs::write(&path, [2; 5000]), "write");
    }
    sync_new(&large(writer), &vec![3; 4 << 20]);
}

fn sync_new(path: &str, data: &[u8]) {
    let mut file = must_io(File::create(path), "create");
    must_io(file.write_all(data), "write");
    must_io(file.sync_all(), "fsync");
}

fn must_io<T>(result: std::io::Result<T>, what: &str) -> T {
    must(result.map_err(|err| err.raw_os_error().unwrap_or(0)), what)
}
