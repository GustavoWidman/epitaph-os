//! `fallocate` on a range that reaches past the end of a file whose last
//! page is partly used, which must still sync, and links to a file whose
//! last name goes meanwhile.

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
    lost_names();
}
