//! Times that an inode of ext4 cannot hold become the nearest it can: the
//! first is in 1901, and the last in 2446, or in 2038 for an inode of 128
//! bytes, which has whole seconds only. They are still that when the inode was
//! read from the disk again.

use std::fs::{self, File, FileTimes};
use std::os::unix::fs::MetadataExt;
use std::process::Command;
use std::time::{Duration, SystemTime};

use cases::fail;
use cases::identity::{expect, must};

const IMAGE: &str = "/far-times.img";
const SMALL: &str = "/far-times-small";
const FIRST: i64 = i32::MIN as i64;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

fn times(path: &str) -> [(i64, i64); 2] {
    let file = must(fs::metadata(path), "stat");
    [
        (file.atime(), file.atime_nsec()),
        (file.mtime(), file.mtime_nsec()),
    ]
}

/// Checks the file `path`, whose inode holds times up to `last`.
fn check(path: &str, last: i64) {
    let far = Duration::new(1 << 40, 5);
    for (time, held) in [
        (SystemTime::UNIX_EPOCH + far, last),
        (SystemTime::UNIX_EPOCH - far, FIRST),
    ] {
        let file = must(File::create(path), "create");
        let set = FileTimes::new().set_accessed(time).set_modified(time);
        must(file.set_times(set), "set the times");
        expect(times(path), [(held, 0); 2], "the times");
        must(file.sync_all(), "fsync");
        drop(file);
        must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop caches");
        expect(times(path), [(held, 0); 2], "the times read again");
        must(fs::remove_file(path), "remove");
    }
}

/// Checks that a write and a change of mode give the file `path` times
/// without the rest of the second.
fn check_whole(path: &str) {
    for round in 0..3 {
        must(fs::write(path, "written"), "write");
        let written = must(fs::metadata(path), "stat");
        let mode = written.permissions();
        must(fs::set_permissions(path, mode), "chmod");
        let changed = must(fs::metadata(path), "stat");
        let parts = [&written, &changed].map(|file| (file.mtime_nsec(), file.ctime_nsec()));
        expect(parts, [(0, 0); 2], &format!("nanoseconds in round {round}"));
    }
}

fn main() {
    check("/far-times", 0x3_7FFF_FFFF);
    must(fs::create_dir(SMALL), "mkdir");
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(16 << 20), "the image's size");
    drop(image);
    run("mkfs.ext4", &["-q", "-F", "-I", "128", IMAGE]);
    run("mount", &["-t", "ext4", "-o", "loop", IMAGE, SMALL]);
    let path = format!("{SMALL}/file");
    check(&path, i64::from(i32::MAX));
    check_whole(&path);
    run("umount", &[SMALL]);
    must(fs::remove_dir(SMALL), "rmdir");
    must(fs::remove_file(IMAGE), "remove the image");
}
