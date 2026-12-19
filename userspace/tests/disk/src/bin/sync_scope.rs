//! What `fsync` and `fdatasync` send to the disk, counted in
//! `/proc/diskstats`: `fsync` of a small file writes that file and the
//! journal, not the data another file holds dirty, and `fdatasync` after
//! an overwrite writes the data alone, with no journal commit. Writeback
//! the kernel starts on its own can land inside a count, so each count
//! gets a few tries. The other way around, `fdatasync` flushes the disk's
//! cache after a direct overwrite that left nothing to write, and `fsync`
//! commits a mode changed before the caches were dropped. A file truncated
//! to nothing and rewritten goes to the disk once closed, with no `fsync`.
//! The files stay under `/written/scope` with a manifest xtask checks on
//! the host.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use disk::device::{self, Aligned, O_DIRECT};
use disk::written::{finish, must, write_new, Model, Rng, PAGE};

const ROOT: &str = "/written/scope";
const TRIES: usize = 3;
/// The dirty data of the other file: 8192 sectors.
const OTHER: usize = 4 << 20;
/// The data of a file rewritten in place of itself: 512 sectors.
const REWRITTEN: usize = 256 << 10;
/// How long a closed file may take to reach the disk: less than half the 5
/// seconds between periodic writebacks, so those cannot pass two rounds in
/// a row.
const SOON: Duration = Duration::from_secs(2);

extern "C" {
    fn sync();
}

/// Runs `attempt` until the sectors it reports are at most `limit`.
fn within(what: &str, limit: u64, mut attempt: impl FnMut(usize) -> u64) {
    let mut seen = Vec::new();
    for round in 0..TRIES {
        let sectors = attempt(round);
        if sectors <= limit {
            return;
        }
        seen.push(sectors);
    }
    fail(format!(
        "{what} wrote {seen:?} sectors in {TRIES} tries, at most {limit} expected"
    ));
}

/// `fsync` of a 4 KiB append leaves the 4 MiB another file holds dirty
/// in memory.
fn other_dirty(model: &mut Model, rng: &mut Rng) {
    let disk = device::of(ROOT);
    let path = format!("{ROOT}/small");
    write_new(model, path.clone(), Vec::new());
    let mut small = must(
        OpenOptions::new().append(true).open(&path),
        "opening to append",
    );
    within("fsync of a 4 KiB append", 1024, |round| {
        // SAFETY: a plain call.
        unsafe { sync() };
        let other = format!("{ROOT}/other{round}");
        if round > 0 {
            let before = format!("{ROOT}/other{}", round - 1);
            must(fs::remove_file(&before), "removing the other file");
            model.remove(&before);
        }
        write_new(model, other, rng.bytes(OTHER));
        let bytes = rng.bytes(PAGE);
        must(small.write_all(&bytes), "appending");
        model
            .get_mut(&path)
            .expect("modelled file")
            .extend_from_slice(&bytes);
        let before = device::counters(disk);
        must(small.sync_all(), "fsync");
        device::counters(disk).write_sectors - before.write_sectors
    });
}

/// `fdatasync` after an overwrite in place writes the page and no commit.
fn overwrite(model: &mut Model, rng: &mut Rng) {
    let disk = device::of(ROOT);
    let path = format!("{ROOT}/overwritten");
    write_new(model, path.clone(), rng.bytes(4 * PAGE));
    let file = must(
        OpenOptions::new().write(true).open(&path),
        "opening to write",
    );
    must(file.sync_all(), "fsync");
    within("fdatasync of an overwritten page", 16, |_| {
        let bytes = rng.bytes(PAGE);
        must(file.write_all_at(&bytes, PAGE as u64), "overwriting");
        model.get_mut(&path).expect("modelled file")[PAGE..2 * PAGE].copy_from_slice(&bytes);
        let before = device::counters(disk);
        must(file.sync_data(), "fdatasync");
        device::counters(disk).write_sectors - before.write_sectors
    });
    // A same-length truncate for inotify changes only timestamps when
    // there are no preallocated blocks past EOF.
    within("fdatasync after a same-length truncate", 16, |_| {
        let bytes = rng.bytes(PAGE);
        must(file.write_all_at(&bytes, 0), "overwriting");
        model.get_mut(&path).expect("modelled file")[..PAGE].copy_from_slice(&bytes);
        must(file.set_len((4 * PAGE) as u64), "notifying readers");
        let before = device::counters(disk);
        must(file.sync_data(), "fdatasync");
        device::counters(disk).write_sectors - before.write_sectors
    });
}

/// `fdatasync` after a direct overwrite of blocks the file has writes
/// nothing, but the data may still sit in the disk's cache.
fn direct_overwrite(model: &mut Model, rng: &mut Rng) {
    let disk = device::whole(device::of(ROOT));
    let path = format!("{ROOT}/direct");
    let file = must(
        OpenOptions::new()
            .write(true)
            .create(true)
            .custom_flags(O_DIRECT)
            .open(&path),
        "opening with O_DIRECT",
    );
    let mut data = Aligned::from(&rng.bytes(4 * PAGE));
    must(file.write_all_at(&data, 0), "writing");
    must(file.sync_all(), "fsync");
    data[PAGE..2 * PAGE].copy_from_slice(&rng.bytes(PAGE));
    // A flush of the kernel's own after the write does as well, and leaves
    // `fdatasync` none to send.
    let before = device::counters(disk);
    must(
        file.write_all_at(&data[PAGE..2 * PAGE], PAGE as u64),
        "overwriting",
    );
    model.insert(path, data.to_vec());
    must(file.sync_data(), "fdatasync");
    if device::counters(disk).flushes == before.flushes {
        fail("fdatasync after a direct overwrite flushed nothing");
    }
}

/// A change of the inode alone is committed by `fsync` through a
/// descriptor opened after the kernel dropped the inode from memory.
fn forgotten(model: &mut Model, rng: &mut Rng) {
    let disk = device::of(ROOT);
    let path = format!("{ROOT}/forgotten");
    write_new(model, path.clone(), rng.bytes(PAGE));
    // SAFETY: a plain call.
    unsafe { sync() };
    let before = device::counters(disk);
    must(
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)),
        "chmod",
    );
    must(
        fs::write("/proc/sys/vm/drop_caches", "3"),
        "dropping caches",
    );
    let file = must(OpenOptions::new().read(true).open(&path), "opening again");
    must(file.sync_all(), "fsync");
    if device::counters(disk).write_sectors == before.write_sectors {
        fail("fsync left a mode changed before drop_caches in memory");
    }
}

/// A file truncated to nothing, rewritten and closed reaches the disk soon
/// after, so a crash seldom finds it empty: many programs replace a file
/// that way without an `fsync`.
fn rewritten(model: &mut Model, rng: &mut Rng) {
    let disk = device::of(ROOT);
    let path = format!("{ROOT}/rewritten");
    write_new(model, path.clone(), rng.bytes(REWRITTEN));
    for round in 0..TRIES {
        // SAFETY: a plain call.
        unsafe { sync() };
        let before = device::counters(disk).write_sectors;
        write_new(model, path.clone(), rng.bytes(REWRITTEN));
        let closed = Instant::now();
        loop {
            let sectors = device::counters(disk).write_sectors - before;
            if sectors >= REWRITTEN as u64 / 512 {
                break;
            }
            if closed.elapsed() > SOON {
                fail(format!(
                    "round {round}: {sectors} sectors written {SOON:?} after a rewritten file closed"
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn main() {
    let mut rng = Rng(0x0073_636f_7065);
    let mut model = Model::new();
    must(fs::create_dir_all(ROOT), "creating /written/scope");
    other_dirty(&mut model, &mut rng);
    overwrite(&mut model, &mut rng);
    direct_overwrite(&mut model, &mut rng);
    forgotten(&mut model, &mut rng);
    rewritten(&mut model, &mut rng);
    finish(&model, ROOT);
}
