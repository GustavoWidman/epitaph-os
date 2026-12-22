//! `fallocate` on a range that reaches past the end of a file whose last
//! page is partly used, which must still sync, and links to a file whose
//! last name goes meanwhile. A file that is cut loses the blocks that
//! `fallocate` reserved past its end, also while what was written to it waits
//! in memory.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::thread;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};
use disk::is_on_cairn;

const PAGE: usize = 4096;
const KEEP_SIZE: u64 = 1;
const PUNCH_HOLE: u64 = 2;
const ZERO_RANGE: u64 = 0x10;
const PATH: &str = "/file-ends";

/// A file of `len` bytes that the disk has.
fn synced(len: usize) -> File {
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create(true).truncate(true);
    let file = must(options.open(PATH), "create");
    must(file.write_all_at(&vec![b'x'; len], 0), "write");
    must(file.sync_all(), "fsync");
    file
}

fn past_the_end() {
    for len in [100, PAGE, PAGE + 100, 3 * PAGE + 1] {
        for (mode, start) in [PUNCH_HOLE | KEEP_SIZE, ZERO_RANGE | KEEP_SIZE, ZERO_RANGE]
            .into_iter()
            .filter(|mode| mode & PUNCH_HOLE != 0 || !is_on_cairn())
            .flat_map(|mode| [(mode, 0), (mode, 50)])
        {
            let what = format!("{len} bytes, mode {mode:#x} from {start}");
            let file = synced(len);
            let bytes = 6 * PAGE as u64 - start;
            let args = [file.as_raw_fd() as u64, mode, start, bytes];
            must(call(Sys::fallocate, args), &what);
            must(file.sync_all(), &format!("fsync after {what}"));
            must(fs::write("/proc/sys/vm/drop_caches", "1"), "drop caches");
            let end = if mode & KEEP_SIZE != 0 { len } else { 6 * PAGE };
            let mut wanted = vec![0; end];
            wanted[..start as usize].fill(b'x');
            expect(must(fs::read(PATH), "read") == wanted, true, &what);
        }
    }
    must(fs::remove_file(PATH), "remove");
}

/// Leaves free pages between used ones where the next file goes, for as long as
/// `body` runs.
fn in_pieces(body: impl FnOnce()) {
    let name = |i: usize| format!("{PATH}-{i}");
    for i in 0..64 {
        let file = must(File::create(name(i)), "create a piece");
        must(file.write_all_at(&[b'x'; PAGE], 0), "write a piece");
        must(file.sync_all(), "fsync a piece");
    }
    let remove = |first: usize| {
        for i in (first..64).step_by(2) {
            must(fs::remove_file(name(i)), "remove a piece");
        }
    };
    remove(0);
    // What is free can be used again once the disk knows.
    must(must(File::open("/"), "open /").sync_all(), "fsync /");
    body();
    remove(1);
}

/// How many pages of the disk hold parts of `file`. `st_blocks` also counts
/// the blocks of a tree of extents, which a file in many pieces needs.
fn mapped(file: &File) -> u64 {
    const FIEMAP: u64 = 0xc020_660b;
    const SYNC: u64 = 1;
    let mut map = [0u64; 4 + 7 * 64];
    (map[1], map[2], map[3]) = (u64::MAX, SYNC, 64);
    let args = [file.as_raw_fd() as u64, FIEMAP, map.as_mut_ptr() as u64];
    must(call(Sys::ioctl, args), "fiemap");
    let count = (map[2] >> 32) as usize;
    let extents = map[4..].as_chunks::<7>().0.iter().take(count);
    extents.map(|extent| extent[2]).sum::<u64>() / PAGE as u64
}

/// Reserves 64 pages, writes 32 and sets the size to `pages`. Returns how many
/// pages of the disk the file then has.
fn reserved_and_cut(pages: u64) -> u64 {
    let _ = fs::remove_file(PATH);
    let file = must(File::create_new(PATH), "create");
    let args = [file.as_raw_fd() as u64, KEEP_SIZE, 0, 64 * PAGE as u64];
    must(call(Sys::fallocate, args), "reserve");
    must(file.write_all_at(&vec![b'x'; 32 * PAGE], 0), "write");
    must(file.set_len(pages * PAGE as u64), "cut");
    must(file.sync_all(), "fsync");
    let mapped = mapped(&file);
    must(fs::remove_file(PATH), "remove");
    mapped
}

fn reserved() {
    expect(
        reserved_and_cut(32),
        32,
        "pages of a file cut where it ends",
    );
    expect(reserved_and_cut(16), 16, "pages of a file cut shorter");
    expect(reserved_and_cut(48), 64, "pages of a file made longer");
}

/// A link made while the last name of its file goes is made or finds no
/// file.
fn lost_names() {
    let (name, other) = ("/file-ends-a", "/file-ends-b");
    for _ in 0..300 {
        must(File::create(name), "create");
        let remover = thread::spawn(move || must(fs::remove_file(name), "remove"));
        match fs::hard_link(name, other) {
            Ok(()) => must(fs::remove_file(other), "remove the link"),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => fail(format!("link to a file that goes: {err}")),
        }
        must(remover.join().map_err(|_| "panic"), "join");
    }
}

fn main() {
    past_the_end();
    if !is_on_cairn() {
        in_pieces(reserved);
    }
    lost_names();
}
