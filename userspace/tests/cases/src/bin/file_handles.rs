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

fn tmpfs() {
    use cases::raw::{at, call, text, Sys, CWD, EFAULT, EOVERFLOW};
    const CONNECT: u64 = 2;
    let dir = "/tmp/handles";
    let path = "/tmp/handles/file";
    must(std::fs::create_dir_all(dir), "directory");
    must(std::fs::write(path, b"hello"), "file");
    let root = must(File::open(dir), "open directory");
    let name = text(path);
    let mut mount = 0i32;
    let mut query = |addr, flags| {
        call(
            Sys::name_to_handle_at,
            [CWD, at(&name), addr, &raw mut mount as u64, flags],
        )
    };
    expect(
        query(0, CONNECT | AT_HANDLE_FID),
        Err(EINVAL),
        "connectable FID",
    );
    expect(
        query(0, CONNECT | 0x1000),
        Err(EINVAL),
        "connectable empty path",
    );
    expect(query(0, 0), Err(EFAULT), "missing handle");
    let mut short = Handle::with_room(11);
    expect(
        query(&raw mut short as u64, CONNECT),
        Err(EOPNOTSUPP),
        "tmpfs has no connectable handles",
    );
    expect(
        query(&raw mut short as u64, 0),
        Err(EOVERFLOW),
        "short buffer",
    );
    expect(
        (short.len, short.kind),
        (12, 255),
        "required size and invalid type",
    );
    let (handle, _) = must(Handle::of(path, 0), "file handle");
    expect((handle.len, handle.kind), (12, 1), "file type");
    let bad = Handle {
        kind: handle.kind | 0x40000,
        ..handle
    };
    expect(bad.open_at(99).err(), Some(EINVAL), "flags before mount");
    let (directory, _) = must(Handle::of(dir, 0), "directory");
    expect(directory.kind, 1, "directory type");
    expect(
        path_of(&must(directory.open(&root), "directory handle")),
        dir.to_string(),
        "directory path",
    );
    let renamed = "/tmp/handles/moved";
    must(std::fs::rename(path, renamed), "rename");
    let file = must(handle.open(&root), "open moved file");
    expect(path_of(&file), renamed.to_string(), "new path");
    must(std::fs::remove_file(renamed), "unlink");
    let again = must(handle.open(&root), "open a deleted file that is open");
    expect(must(again.metadata(), "stat").nlink(), 0, "its names");
    drop((file, again));
    expect(handle.open(&root).err(), Some(ESTALE), "deleted file");
    // A directory is found under the one it was moved to last.
    let [from, to] = ["from", "to"].map(|name| format!("{dir}/{name}"));
    must(std::fs::create_dir_all(format!("{from}/inner")), "from");
    must(std::fs::create_dir(&to), "to");
    let (inner, _) = must(Handle::of(&format!("{from}/inner"), 0), "inner");
    must(
        std::fs::rename(format!("{from}/inner"), format!("{to}/inner")),
        "move",
    );
    expect(
        path_of(&must(inner.open(&root), "open the moved directory")),
        format!("{to}/inner"),
        "its path",
    );
    must(std::fs::remove_dir(format!("{to}/inner")), "remove it");
    expect(inner.open(&root).err(), Some(ESTALE), "deleted directory");
    must(std::fs::remove_dir_all(dir), "remove the rest");
}

fn main() {
    tmpfs();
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

    let (connected, _) = must(Handle::of(&inner.at(""), 2), "connectable cgroup");
    expect(
        connected.kind,
        0x30000 | FILEID_KERNFS,
        "connectable directory",
    );
    expect(
        path_of(&must(connected.open(&root), "open connected")),
        inner.at(""),
        "connected path",
    );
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
