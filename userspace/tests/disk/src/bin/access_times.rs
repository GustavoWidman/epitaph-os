//! When a read moves the access time of a file on the disk: only if the file
//! changed since the last one, or that was a day ago.
use std::fs::{self, File, FileTimes};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::thread::sleep;
use std::time::{Duration, SystemTime};

use cases::identity::{expect, must};
use cases::raw::{call, Sys};

const O_NOATIME: i32 = 0o1000000;
const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
const FS_NOATIME_FL: u32 = 0x80;

fn main() {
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
}
