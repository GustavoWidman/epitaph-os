//! When a read moves the access time of a file, on the disk and in memory:
//! only if the file changed since the last one, or that was a day ago. With
//! `strictatime` every read does, and with `noatime` none. The root on a disk
//! has `relatime`.
use std::fs::{self, File, FileTimes};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::thread::sleep;
use std::time::{Duration, SystemTime};

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys};

const O_NOATIME: i32 = 0o1000000;
const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
const FS_NOATIME_FL: u32 = 0x80;

const MS_REMOUNT: u64 = 1 << 5;
const MS_NOATIME: u64 = 1 << 10;
const MS_BIND: u64 = 1 << 12;
const MS_RELATIME: u64 = 1 << 21;
const MS_STRICTATIME: u64 = 1 << 24;

fn main() {
    let mounts = must(fs::read_to_string("/proc/mounts"), "/proc/mounts");
    let root = mounts
        .lines()
        .rfind(|line| line.split(' ').nth(1) == Some("/"));
    let flags = root.and_then(|line| line.split(' ').nth(3)).unwrap_or("");
    let relatime = flags.split(',').any(|flag| flag == "relatime");
    expect(
        relatime,
        true,
        &format!("relatime among the root's {flags}"),
    );

    let path = "/access-times";
    let mut options = File::options();
    options.read(true).write(true);
    let file = must(options.clone().create_new(true).open(path), "create");
    must(file.write_all_at(b"first", 0), "write");
    let accessed = || must(must(file.metadata(), "stat").accessed(), "atime");
    let set = |time| must(file.set_times(FileTimes::new().set_accessed(time)), "utime");
    // Longer than the clock takes for a step of the times.
    let wait = || sleep(Duration::from_millis(20));
    let moves = |by: &File, want: bool, what: &str| {
        let before = accessed();
        wait();
        must(by.read_at(&mut [0; 4], 0), "read");
        expect(accessed() > before, want, what);
    };

    moves(&file, true, "the first read after a write");
    for _ in 0..3 {
        moves(&file, false, "another read");
    }
    must(file.write_all_at(b"again", 0), "write");
    moves(&file, true, "a read after a write");
    moves(&file, false, "the read after it");
    must(file.sync_all(), "fsync");
    moves(&file, false, "a read after the writeback");
    must(file.set_len(3), "truncate");
    moves(&file, true, "a read after a truncate");

    let now = SystemTime::now();
    let day = Duration::from_secs(86400);
    set(now + day);
    moves(&file, false, "a read before the time");
    set(now - day * 2);
    let quiet = must(options.custom_flags(O_NOATIME).open(path), "open");
    moves(&quiet, false, "a read with O_NOATIME");
    moves(&file, true, "a read two days later");

    let mut flags = 0u32;
    let fd = file.as_raw_fd() as u64;
    let at = &raw mut flags as u64;
    must(call(Sys::ioctl, [fd, FS_IOC_GETFLAGS, at]), "get flags");
    let flags = flags | FS_NOATIME_FL;
    let at = &raw const flags as u64;
    must(call(Sys::ioctl, [fd, FS_IOC_SETFLAGS, at]), "set flags");
    moves(&file, false, "a read of a file with the noatime flag");
    must(fs::remove_file(path), "remove");

    by_mount("/access-times-of", "/access-times-of", "", MS_BIND);
    by_mount("/access-times-of", "tmpfs", "tmpfs", 0);
}

/// What the flags of a mount say of its files, for one of `source` at `dir`.
fn by_mount(dir: &str, source: &str, kind: &str, flags: u64) {
    must(fs::create_dir(dir), "mkdir");
    let place = text(dir);
    let mount = |source: &str, kind: &str, flags: u64| {
        let (source, kind) = (text(source), text(kind));
        let args = [at(&source), at(&place), at(&kind), flags, 0];
        must(call(Sys::mount, args), "mount");
    };
    mount(source, kind, flags);
    let path = format!("{dir}/file");
    must(fs::write(&path, b"some"), "write");
    // Whether each of three reads moves the time.
    let moves = || {
        [(); 3].map(|()| {
            let accessed = || must(must(fs::metadata(&path), "stat").accessed(), "atime");
            let before = accessed();
            sleep(Duration::from_millis(20));
            must(fs::read(&path), "read");
            accessed() > before
        })
    };
    for (rule, name, want) in [
        (MS_NOATIME, "noatime", [false; 3]),
        (MS_RELATIME, "relatime", [true, false, false]),
        (MS_STRICTATIME, "strictatime", [true; 3]),
        (MS_RELATIME, "relatime again", [false; 3]),
    ] {
        mount("none", "", MS_REMOUNT | MS_BIND | rule);
        expect(moves(), want, &format!("reads with {name} of {source}"));
    }
    must(call(Sys::umount2, [at(&place), 0]), "umount");
    must(fs::remove_dir_all(dir), "remove");
}
