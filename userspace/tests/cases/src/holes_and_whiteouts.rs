//! `SEEK_DATA` and `SEEK_HOLE`, and the whiteouts `RENAME_WHITEOUT` leaves,
//! on whatever filesystem a directory is of.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};

use crate::identity::{become_user, expect, isolated, must, GROUP, USER};
use crate::raw::{at, call, text, Sys, CWD, EEXIST, EINVAL, ENXIO};

const SEEK_DATA: u64 = 3;
const SEEK_HOLE: u64 = 4;
const RENAME_NOREPLACE: u64 = 1;
const RENAME_EXCHANGE: u64 = 2;
const RENAME_WHITEOUT: u64 = 4;
/// Larger than a page of either architecture, and a multiple of it.
const CHUNK: u64 = 64 * 1024;

fn seek(file: &File, offset: u64, whence: u64) -> Result<u64, i32> {
    call(Sys::lseek, [file.as_raw_fd() as u64, offset, whence])
}

/// The runs of data a walk with `SEEK_DATA` and `SEEK_HOLE` finds.
fn runs(file: &File) -> Vec<(u64, u64)> {
    let mut runs = Vec::new();
    let mut at = 0;
    while let Ok(data) = seek(file, at, SEEK_DATA) {
        at = must(seek(file, data, SEEK_HOLE), "SEEK_HOLE");
        runs.push((data, at));
    }
    runs
}

/// Checks the holes of a new file at `path`.
pub fn holes(path: &str) {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path);
    let file = must(file.map_err(|_| 0), "creating");
    let write = |offset: u64, len: usize| {
        let data = vec![b'd'; len];
        must(file.write_all_at(&data, offset).map_err(|_| 0), "writing");
    };
    expect(
        seek(&file, 0, SEEK_DATA),
        Err(ENXIO),
        "data of an empty file",
    );
    write(2 * CHUNK, CHUNK as usize);
    write(5 * CHUNK, 10);
    must(file.set_len(9 * CHUNK).map_err(|_| 0), "growing");
    let page = 4096;
    let want = [(2 * CHUNK, 3 * CHUNK), (5 * CHUNK, 5 * CHUNK + page)];
    expect(&runs(&file)[..], &want[..], "the runs before writeback");
    must(file.sync_all().map_err(|_| 0), "fsync");
    expect(&runs(&file)[..], &want[..], "the runs on the disk");
    expect(seek(&file, 0, SEEK_HOLE), Ok(0), "the hole at the start");
    let inside = 2 * CHUNK + 100;
    expect(seek(&file, inside, SEEK_DATA), Ok(inside), "within data");
    let refused = seek(&file, 6 * CHUNK, SEEK_DATA);
    expect(refused, Err(ENXIO), "data in the last hole");
    let refused = seek(&file, 9 * CHUNK, SEEK_HOLE);
    expect(refused, Err(ENXIO), "a hole at the end");
    for whence in [SEEK_DATA, SEEK_HOLE] {
        let refused = seek(&file, -1i64 as u64, whence);
        expect(refused, Err(ENXIO), "a hole or data before the start");
    }
    // The end of a file is a hole.
    must(file.set_len(5 * CHUNK + 10).map_err(|_| 0), "shrinking");
    let end = seek(&file, 5 * CHUNK, SEEK_HOLE);
    expect(end, Ok(5 * CHUNK + 10), "the hole at the end");
}

fn rename(from: &str, to: &str, flags: u64) -> Result<u64, i32> {
    let (from, to) = (text(from), text(to));
    call(Sys::renameat2, [CWD, at(&from), CWD, at(&to), flags])
}

fn whiteouts(dir: &str, counts_dirs: bool) {
    let path = |name: &str| format!("{dir}/{name}");
    for name in ["a", "b"] {
        must(fs::write(path(name), name).map_err(|_| 0), "creating");
    }
    let refused = rename(&path("a"), &path("b"), RENAME_WHITEOUT | RENAME_EXCHANGE);
    expect(refused, Err(EINVAL), "an exchange with a whiteout");
    let refused = rename(&path("a"), &path("b"), RENAME_WHITEOUT | RENAME_NOREPLACE);
    expect(refused, Err(EEXIST), "a target that is there");
    let whiteout = |name: &str| {
        let meta = must(fs::symlink_metadata(path(name)).map_err(|_| 0), "stat");
        expect(meta.file_type().is_char_device(), true, "a device");
        expect((meta.rdev(), meta.nlink()), (0, 1), "its number");
        expect(meta.mode() & 0o7777, 0, "its mode");
        (meta.uid(), meta.gid())
    };
    must(rename(&path("a"), &path("b"), RENAME_WHITEOUT), "renaming");
    expect(whiteout("a"), (0, 0), "the owner");
    expect(fs::read(path("b")).ok(), Some(b"a".to_vec()), "the file");

    // Who may rename may leave one, as it stands for no device.
    let own = path("own");
    must(fs::create_dir(&own).map_err(|_| 0), "mkdir");
    let given = std::os::unix::fs::chown(&own, Some(USER), Some(GROUP));
    must(given.map_err(|_| 0), "chown");
    isolated(|| {
        become_user(USER, GROUP, &[GROUP]);
        must(fs::create_dir(path("own/d")).map_err(|_| 0), "mkdir");
        must(
            rename(&path("own/d"), &path("own/e"), RENAME_WHITEOUT),
            "renaming",
        );
    });
    expect(whiteout("own/d"), (USER, GROUP), "the owner");
    let links = must(fs::metadata(&own).map_err(|_| 0), "stat").nlink();
    let wanted = if counts_dirs { 3 } else { 1 };
    expect(links, wanted, "the links of the directory");
}

/// Checks both in `base`, a directory that is there. `counts_dirs` is whether
/// each directory in another is a link of that one.
pub fn check(base: &str, counts_dirs: bool) {
    let dir = format!("{base}/holes_and_whiteouts");
    must(fs::create_dir(&dir).map_err(|_| 0), "mkdir");
    holes(&format!("{dir}/holes"));
    whiteouts(&dir, counts_dirs);
    must(fs::remove_dir_all(&dir).map_err(|_| 0), "cleaning up");
}
