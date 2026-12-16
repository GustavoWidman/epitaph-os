//! Mount option validation and expiry on an idle mount.
use cases::identity::{expect, must};
use cases::mount_fds::{close, fsopen, set};
use cases::raw::{call, Sys, EAGAIN, EINVAL};
use std::fs;

fn main() {
    for kind in ["tmpfs", "ext4", "proc"] {
        let fd = must(fsopen(kind), "fsopen");
        expect(
            set(fd, "no_such_option", Some("1")),
            Err(EINVAL),
            "unknown option",
        );
        expect(set(fd, "", Some("a")), Err(EINVAL), "empty key");
        close(fd);
    }
    let fd = must(fsopen("ext4"), "fsopen");
    for (key, value) in [
        ("data", "garbage"),
        ("errors", "fail"),
        ("commit", "abc"),
        ("commit", "08"),
        ("commit", "2147483647"),
        ("journal_ioprio", "8"),
        ("mb_optimize_scan", "2"),
        ("inode_readahead_blks", "3"),
    ] {
        expect(set(fd, key, Some(value)), Err(EINVAL), key);
    }
    must(set(fd, "inode_readahead_blks", Some("0x10")), "hex blocks");
    must(set(fd, "inode_readahead_blks", Some("010")), "octal blocks");
    close(fd);
    let dir = "/tmp/mount-options";
    must(fs::create_dir(dir), "mkdir");
    let target = c"/tmp/mount-options".as_ptr() as u64;
    expect(
        call(Sys::mount, [0, target, c"ext4".as_ptr() as u64, 0, 0]),
        Err(EINVAL),
        "no source",
    );
    must(
        call(Sys::mount, [0, target, c"tmpfs".as_ptr() as u64, 0, 0]),
        "tmpfs",
    );
    let expire = || call(Sys::umount2, [target, 4]);
    expect(expire(), Err(EAGAIN), "first expiry");
    must(fs::metadata(dir), "access");
    expect(expire(), Err(EAGAIN), "expiry after access");
    expect(expire(), Ok(0), "idle mount");
    must(fs::remove_dir(dir), "rmdir");
}
