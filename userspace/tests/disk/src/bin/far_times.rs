//! Times that an inode of ext4 cannot hold become the nearest it can: the
//! first is in 1901 and the last in 2446. They are still that when the inode
//! was read from the disk again.

use std::fs::{self, File, FileTimes};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, SystemTime};

use cases::identity::{expect, must};

const PATH: &str = "/far-times";
const FIRST: i64 = i32::MIN as i64;
const LAST: i64 = 0x3_7FFF_FFFF;

fn times() -> [(i64, i64); 2] {
    let file = must(fs::metadata(PATH), "stat");
    [
        (file.atime(), file.atime_nsec()),
        (file.mtime(), file.mtime_nsec()),
    ]
}

fn main() {
    let far = Duration::new(1 << 40, 5);
    for (time, held) in [
        (SystemTime::UNIX_EPOCH + far, LAST),
        (SystemTime::UNIX_EPOCH - far, FIRST),
    ] {
        let file = must(File::create(PATH), "create");
        let set = FileTimes::new().set_accessed(time).set_modified(time);
        must(file.set_times(set), "set the times");
        expect(times(), [(held, 0); 2], "the times");
        must(file.sync_all(), "fsync");
        drop(file);
        must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop caches");
        expect(times(), [(held, 0); 2], "the times read again");
        must(fs::remove_file(PATH), "remove");
    }
}
