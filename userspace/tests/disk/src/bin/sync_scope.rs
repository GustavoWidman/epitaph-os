//! What `fsync` and `fdatasync` send to the disk, counted in
//! `/proc/diskstats`: `fsync` of a small file writes that file and the
//! journal, not the data another file holds dirty, and `fdatasync` after
//! an overwrite writes the data alone, with no journal commit. Writeback
//! the kernel starts on its own can land inside a count, so each count
//! gets a few tries. The files stay under `/written/scope` with a manifest
//! xtask checks on the host.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileExt;

use cases::fail;
use disk::device;
use disk::written::{finish, must, write_new, Model, Rng, PAGE};

const ROOT: &str = "/written/scope";
const TRIES: usize = 3;
/// The dirty data of the other file: 8192 sectors.
const OTHER: usize = 4 << 20;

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
}

fn main() {
    let mut rng = Rng(0x0073_636f_7065);
    let mut model = Model::new();
    must(fs::create_dir_all(ROOT), "creating /written/scope");
    other_dirty(&mut model, &mut rng);
    overwrite(&mut model, &mut rng);
    finish(&model, ROOT);
}
