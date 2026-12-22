//! A group whose `cpu.max` leaves it hardly any time writes and syncs files.
//! It runs out of time in the midst of an `fsync` too, where it holds what
//! every other `fsync` of the filesystem needs. So it may stop only after
//! that: nobody outside waits for its next period.

use std::fs::{self, File};
use std::io::Write;
use std::time::{Duration, Instant};

use cases::fail;
use cases::groups::{spawn_in, Group};
use cases::identity::must;
use cases::supervise::{end_with_parent, until};

const DIR: &str = "/starved-sync";
const QUOTA_US: u64 = 1000;
/// How long each group is watched.
const WATCHED: Duration = Duration::from_secs(4);
const SMALL_FILES: usize = 64;

fn main() {
    // Other machines on the host may hold up a sync for a tenth of a second.
    let periods: &[u64] = match cases::shared_host() {
        true => &[1_000_000],
        false => &[100_000, 1_000_000],
    };
    for &period in periods {
        let worst = beside_a_group(period);
        println!("starved_sync: worst fsync {worst:?} beside a period of {period} us");
        if worst >= Duration::from_micros(period) {
            fail(format!(
                "an fsync took {worst:?} beside a group with a period of {period} us"
            ));
        }
    }
}

/// The longest that a small new file takes to sync while a group writes with
/// 1 ms of CPU time in each `period`.
fn beside_a_group(period: u64) -> Duration {
    must_io(fs::create_dir_all(format!("{DIR}/group")), "mkdir");
    let group = Group::new("starved", "+cpu");
    spawn_in(&group, || {
        end_with_parent();
        loop {
            write_and_sync();
        }
    });
    let is_there = || fs::exists(format!("{DIR}/group/large")).unwrap_or(false);
    until("the group writes", is_there);
    group.set("cpu.max", format!("{QUOTA_US} {period}"));
    until("the group stops", || {
        group.number("cpu.stat", "nr_throttled ") > 0
    });
    let mut worst = Duration::ZERO;
    let start = Instant::now();
    for number in 0.. {
        if start.elapsed() >= WATCHED {
            break;
        }
        let path = format!("{DIR}/small-{number}");
        let begin = Instant::now();
        sync_new(&path, &[1; 4096]);
        worst = worst.max(begin.elapsed());
        must_io(fs::remove_file(&path), "unlink");
    }
    // Its debt may be of many periods, but a kill ends the wait.
    drop(group);
    must_io(fs::remove_dir_all(DIR), "rm -r");
    worst
}

/// What the group does: a lot of metadata and data for each `fsync`.
fn write_and_sync() {
    for number in 0..SMALL_FILES {
        let path = format!("{DIR}/group/{number}");
        let _ = fs::remove_file(&path);
        must_io(fs::write(&path, [2; 5000]), "write");
    }
    sync_new(&format!("{DIR}/group/large"), &vec![3; 4 << 20]);
}

fn sync_new(path: &str, data: &[u8]) {
    let mut file = must_io(File::create(path), "create");
    must_io(file.write_all(data), "write");
    must_io(file.sync_all(), "fsync");
}

fn must_io<T>(result: std::io::Result<T>, what: &str) -> T {
    must(result.map_err(|err| err.raw_os_error().unwrap_or(0)), what)
}
