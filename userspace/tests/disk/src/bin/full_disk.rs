//! Writes on a nearly full disk: the blocks a truncate or a removal frees
//! are there for the next write, though no commit has made them free on the
//! disk yet, `fsync` then finds room for all of it, and a write the disk has
//! no room for fails with `ENOSPC` and leaves the rest alone. What fills the
//! disk has no name, so it goes however the test ends, and other tests have
//! room; the rest stays under `/written/full` with a manifest xtask checks on
//! the host.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::io::AsRawFd;

use cases::fail;
use cases::raw::{call, Sys};
use disk::{
    is_on_cairn,
    written::{finish, must, write_new, Model, Rng},
};
use std::os::unix::fs::FileExt;

const ROOT: &str = "/written/full";
/// What stays free beside the filler: one file fits, two do not. Kernels
/// keep some of it back for metadata.
const ROOM: u64 = 28 << 20;
const FILE: usize = 10 << 20;
const ENOSPC: i32 = 28;

#[repr(C)]
struct StatFs {
    f_type: i64,
    f_bsize: i64,
    f_blocks: u64,
    f_bfree: u64,
    rest: [u64; 11],
}

extern "C" {
    fn sync();
    fn statfs(path: *const i8, buf: *mut StatFs) -> i32;
    fn fallocate(fd: i32, mode: i32, offset: i64, len: i64) -> i32;
}

fn free_bytes() -> u64 {
    let path = CString::new(ROOT).expect("no NUL");
    let mut stats = StatFs {
        f_type: 0,
        f_bsize: 0,
        f_blocks: 0,
        f_bfree: 0,
        rest: [0; 11],
    };
    // SAFETY: the path ends in NUL and the buffer is as long as the
    // kernel's `struct statfs`.
    if unsafe { statfs(path.as_ptr().cast(), &mut stats) } != 0 {
        fail(format!("statfs failed: {}", io::Error::last_os_error()));
    }
    stats.f_bfree * stats.f_bsize as u64
}

/// A new file that lasts as long as it is open.
fn nameless(name: &str) -> File {
    let path = format!("{ROOT}/{name}");
    let file = must(File::create(&path), "creating a file to fill the disk");
    must(fs::remove_file(&path), "removing its name");
    file
}

/// Writes `len` bytes, for a filesystem that allocates only what is written.
fn fill(mut file: &File, len: u64, rng: &mut Rng) {
    let chunk = rng.bytes(1 << 20);
    for _ in 0..len / chunk.len() as u64 {
        must(file.write_all(&chunk), "filling the disk");
    }
    must(file.sync_all(), "fsync of the filler");
}

fn main() {
    let mut rng = Rng(0x6675_6c6c);
    let mut model = Model::new();
    must(fs::create_dir_all(ROOT), "creating /written/full");
    let filler = nameless("filler");
    // SAFETY: a plain call.
    unsafe { sync() };
    let len = free_bytes().saturating_sub(ROOM);
    let allocates = !is_on_cairn();
    if !allocates {
        fill(&filler, len, &mut rng);
    // SAFETY: a plain call on an open descriptor.
    } else if unsafe { fallocate(filler.as_raw_fd(), 0, 0, len as i64) } != 0 {
        fail(format!(
            "fallocate of {len} bytes failed: {}",
            io::Error::last_os_error()
        ));
    }

    // Each round frees what the one before wrote, and commits nothing.
    let path = format!("{ROOT}/again");
    for round in 0..4 {
        match round % 2 {
            0 => must(File::create(&path).map(drop), "truncating"),
            _ => must(fs::remove_file(&path), "removing"),
        }
        write_new(&mut model, path.clone(), rng.bytes(FILE));
        must(
            File::open(&path).and_then(|file| file.sync_all()),
            "fsync of a file written over freed blocks",
        );
    }

    let reserved = format!("{ROOT}/reserved");
    let space = must(File::create(&reserved), "create for preallocation");
    let fd = space.as_raw_fd() as u64;
    if allocates {
        cases::identity::must(call(Sys::fallocate, [fd, 0, 512, 65536]), "preallocate");
    }
    let before = free_bytes();
    let mut file = nameless("too-big");
    let chunk = rng.bytes(1 << 20);
    let mut written = 0;
    let err = loop {
        match file.write_all(&chunk) {
            Ok(()) if written > ROOM => fail(format!(
                "more data went on the disk than it has room for: {written} bytes with {before} free"
            )),
            Ok(()) => written += chunk.len() as u64,
            Err(err) => break err,
        }
    };
    if err.raw_os_error() != Some(ENOSPC) {
        fail(format!("a write past the disk's room failed with {err}"));
    }
    must(file.sync_all(), "fsync of what fitted");
    if allocates {
        must(
            space.write_all_at(&[1; 65536], 512),
            "write reserved blocks on a full disk",
        );
        cases::identity::must(call(Sys::fallocate, [fd, 3, 512, 32768]), "punch a hole");
        must(space.write_all_at(&[2; 10], 69632), "write after punch");
        must(space.sync_all(), "sync after punch");
    }
    drop(space);
    must(fs::remove_file(&reserved), "remove preallocation");
    drop((file, filler));
    finish(&model, ROOT);
}
