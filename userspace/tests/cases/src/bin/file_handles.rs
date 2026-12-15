//! `name_to_handle_at` and `open_by_handle_at` for control groups, whose
//! handle is the id that programs know a group by, and the arguments the two
//! refuse.

use std::fs::File;
use std::os::unix::fs::MetadataExt;

use cases::groups::Group;
use cases::handles::{path_of, Handle};
use cases::identity::{become_user, expect, isolated, must};
use cases::raw::{EBADF, EINVAL, ENOENT, EOPNOTSUPP, EPERM, ESTALE};

const AT_HANDLE_FID: u64 = 0x200;
const FILEID_KERNFS: i32 = 0xfe;

fn main() {
    let outer = Group::new("handles", "");
    let inner = outer.below("inner");
    let root = must(File::open(Group::root().at("")), "open the root");
    let (handle, mount) = must(Handle::of(&inner.at(""), 0), "name_to_handle_at");
    expect(
        (handle.len, handle.kind),
        (8, FILEID_KERNFS),
        "its length and type",
    );
    let ino = must(std::fs::metadata(inner.at("")), "stat").ino();
    expect(&handle.bytes[..8], &ino.to_ne_bytes()[..], "its bytes");
    let mounts = must(std::fs::read_to_string("/proc/self/mountinfo"), "mountinfo");
    let line = mounts
        .lines()
        .find(|line| line.contains(" /sys/fs/cgroup "));
    let id = line.and_then(|line| line.split(' ').next()?.parse().ok());
    expect(id, Some(mount), "the id of its mount");

    let opened = must(handle.open(&root), "open_by_handle_at");
    expect(path_of(&opened), inner.at(""), "the path of what it opened");
    isolated(|| {
        become_user(1000, 1000, &[]);
        expect(handle.open(&root).err(), Some(EPERM), "an ordinary user");
    });
    drop(opened);
    drop(inner);
    expect(
        handle.open(&root).err(),
        Some(ESTALE),
        "a group that is gone",
    );

    let (outer, _) = must(Handle::of(&outer.at(""), 0), "name_to_handle_at");
    let short = Handle { len: 0, ..outer };
    expect(
        short.open(&root).err(),
        Some(EINVAL),
        "a handle with no bytes",
    );
    let long = Handle { len: 129, ..outer };
    expect(long.open(&root).err(), Some(EINVAL), "a handle too long");
    expect(outer.open_at(99).err(), Some(EBADF), "no mount");
    let missing = Handle::of("/sys/fs/cgroup/missing", 0);
    expect(missing.err(), Some(ENOENT), "no file");
    let flag = Handle::of("/sys/fs/cgroup", 0x4000);
    expect(flag.err(), Some(EINVAL), "an unknown flag");
    let proc = Handle::of("/proc/version", 0);
    expect(proc.err(), Some(EOPNOTSUPP), "a filesystem without handles");
    let (proc, _) = must(Handle::of("/proc/version", AT_HANDLE_FID), "AT_HANDLE_FID");
    expect(proc.len >= 8, true, "a handle that only tells files apart");
}
