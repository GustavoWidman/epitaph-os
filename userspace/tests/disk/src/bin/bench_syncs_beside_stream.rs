//! How long the `fsync` of a new file of 4 KiB takes beside a thread that
//! writes a large file over and over, faster than the disk takes it, and how
//! fast that thread is. Printed as lines `bench <name> <value> <unit>`. The
//! numbers are not judged.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::bench;
use cases::identity::must;

const MIB: usize = 1 << 20;
/// More than may be dirty at a time.
const LARGE: usize = 768;
/// How long the writer runs ahead, so that dirty pages press.
const AHEAD: Duration = Duration::from_secs(3);
/// Enough for a 99th percentile.
const SYNCS: usize = 300;
/// On a disk that takes long for each, fewer have to do.
const LONGEST: Duration = Duration::from_secs(60);
const DIR: &str = "/syncs-beside";

/// Writes until `done`, and returns the MiB per second and the longest call in
/// milliseconds from `AHEAD` on.
fn stream(done: &AtomicBool) -> (f64, f64) {
    let path = "/bench-stream";
    let file = must(File::create(path), "create the large file");
    let piece = vec![3; MIB];
    let start = Instant::now();
    let mut since = None;
    let (mut written, mut longest) = (0, Duration::ZERO);
    for at in 0_usize.. {
        if done.load(Ordering::Relaxed) {
            break;
        }
        if since.is_none() && start.elapsed() >= AHEAD {
            since = Some(Instant::now());
            (written, longest) = (0, Duration::ZERO);
        }
        let before = Instant::now();
        let offset = (at % LARGE * MIB) as u64;
        must(file.write_all_at(&piece, offset), "write");
        longest = longest.max(before.elapsed());
        written += 1;
    }
    let took = since.unwrap_or(start).elapsed().as_secs_f64();
    must(fs::remove_file(path), "remove the large file");
    (f64::from(written) / took, longest.as_secs_f64() * 1e3)
}

/// The times of the syncs in milliseconds, in order.
fn syncs() -> Vec<f64> {
    let start = Instant::now();
    let mut each = Vec::new();
    while each.len() < SYNCS && start.elapsed() < LONGEST {
        let path = format!("{DIR}/{}", each.len());
        let file = must(File::create(&path), "create");
        must(file.write_all_at(&[1; 4096], 0), "write");
        let before = Instant::now();
        must(file.sync_all(), "fsync");
        each.push(before.elapsed().as_secs_f64() * 1e3);
        must(fs::remove_file(path), "remove");
        thread::sleep(Duration::from_millis(1));
    }
    each.sort_by(f64::total_cmp);
    each
}

fn main() {
    must(fs::create_dir(DIR), "mkdir");
    let done = AtomicBool::new(false);
    let (each, (rate, longest)) = thread::scope(|scope| {
        let writer = scope.spawn(|| stream(&done));
        thread::sleep(AHEAD);
        let each = syncs();
        done.store(true, Ordering::Relaxed);
        (each, writer.join().expect("the thread that writes"))
    });
    let mut report = bench::report();
    let mut line = |what: &str, value, unit: &str| {
        report(&format!("syncs_beside_stream_{what}"), value, unit);
    };
    line("count", each.len() as f64, "syncs");
    line("p50", each[each.len() / 2], "ms");
    line("p99", each[each.len() * 99 / 100], "ms");
    line("max", each[each.len() - 1], "ms");
    line("rate", rate, "MiB/s");
    line("longest_write", longest, "ms");
    must(fs::remove_dir(DIR), "rmdir");
}
