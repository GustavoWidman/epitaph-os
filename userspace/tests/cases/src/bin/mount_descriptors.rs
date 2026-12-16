//! Mounts held by descriptors: `open_tree`, `move_mount`, `fsopen` and its
//! relatives, and `mount_setattr`.

use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};

use cases::identity::{become_user, expect};
use cases::namespaces::*;
use cases::raw::{at, call, text, Sys, CWD, EBUSY, EINVAL, ELOOP, ENODEV, EPERM, EROFS};
use cases::sys;

const HERE: &str = "/tmp/mount_descriptors";

const OPEN_TREE_CLONE: u64 = 1;
const AT_RECURSIVE: u64 = 0x8000;
const AT_EMPTY_PATH: u64 = 0x1000;
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 4;

const SET_FLAG: u64 = 0;
const SET_STRING: u64 = 1;
const CREATE: u64 = 6;
const RECONFIGURE: u64 = 7;

const ATTR_RDONLY: u64 = 1;
const ATTR_NOSUID: u64 = 2;
const ATTR_ATIME: u64 = 0x70;
const ATTR_NOATIME: u64 = 0x10;
const ATTR_NOSYMFOLLOW: u64 = 0x20_0000;

fn path(name: &str) -> String {
    format!("{HERE}/{name}")
}

fn open_tree(name: &str, flags: u64) -> Result<u64, i32> {
    let name = text(&path(name));
    call(Sys::open_tree, [CWD, at(&name), flags])
}

/// Puts the mount `fd` holds on `name`.
fn attach(fd: u64, name: &str) -> Result<u64, i32> {
    let (empty, to) = (text(""), text(&path(name)));
    let args = [fd, at(&empty), CWD, at(&to), MOVE_MOUNT_F_EMPTY_PATH];
    call(Sys::move_mount, args)
}

fn fsopen(kind: &str) -> Result<u64, i32> {
    let kind = text(kind);
    call(Sys::fsopen, [at(&kind), 0])
}

fn set(fd: u64, key: &str, value: Option<&str>) -> Result<u64, i32> {
    let key = text(key);
    match value {
        None => call(Sys::fsconfig, [fd, SET_FLAG, at(&key), 0, 0]),
        Some(value) => {
            let value = text(value);
            call(Sys::fsconfig, [fd, SET_STRING, at(&key), at(&value), 0])
        }
    }
}

fn command(fd: u64, command: u64) -> Result<u64, i32> {
    call(Sys::fsconfig, [fd, command, 0, 0, 0])
}

fn fsmount(fd: u64, attributes: u64) -> Result<u64, i32> {
    call(Sys::fsmount, [fd, 0, attributes])
}

fn setattr(name: &str, flags: u64, on: u64, off: u64, propagation: u64) -> Result<u64, i32> {
    let name = text(&path(name));
    let attr = [on, off, propagation, 0u64];
    let args = [CWD, at(&name), flags, attr.as_ptr() as u64, 32];
    call(Sys::mount_setattr, args)
}

fn close(fd: u64) {
    // SAFETY: the test opened it and is done with it.
    unsafe { sys::close(fd as i32) };
}

/// The error of writing a file in `name`.
fn writing(name: &str) -> Option<i32> {
    fs::write(path(name), "x")
        .err()
        .and_then(|err| err.raw_os_error())
}

fn options(name: &str) -> String {
    mount_at(&path(name)).map_or_else(String::new, |mount| mount.options)
}

/// A filesystem made by descriptor is nowhere until it is put somewhere,
/// and can be used before.
fn made() {
    expect(fsopen("nothing"), Err(ENODEV), "an unknown type");
    let setup = must(fsopen("tmpfs"), "fsopen");
    expect(fsmount(setup, 0), Err(EINVAL), "a mount too soon");
    must(set(setup, "mode", Some("0751")), "a mode");
    must(set(setup, "size", Some("1m")), "a size");
    must(command(setup, CREATE), "create");
    expect(set(setup, "ro", None), Err(EBUSY), "an option too late");
    let mount = must(fsmount(setup, ATTR_NOSUID), "fsmount");
    expect(fsmount(setup, 0), Err(EBUSY), "a second mount");
    let before = mounts_of("self");
    let file = text("early");
    close(must(
        call(Sys::openat, [mount, at(&file), 0o101, 0o600]),
        "a file before the mount is seen",
    ));
    must(attach(mount, "made"), "attach");
    expect(
        mounts_of("self").len() as u64,
        before.len() as u64 + 1,
        "mounts",
    );
    expect(fs::exists(path("made/early")).ok(), Some(true), "its file");
    let mode = fs::metadata(path("made")).map(|meta| meta.mode() & 0o7777);
    expect(mode.ok(), Some(0o751), "its mode");
    expect(&*options("made"), "rw,nosuid,relatime", "its options");
    close(mount);
    must(umount(&path("made"), 0), "umount");
    close(setup);
    let wrong = must(fsopen("tmpfs"), "fsopen");
    let refused = set(wrong, "mode", Some("rather")).and_then(|_| command(wrong, CREATE));
    expect(refused, Err(EINVAL), "a wrong option");
    close(wrong);
}

/// `fspick` changes the filesystem, not the mount.
fn picked() {
    must(mount("tmpfs", &path("made"), "tmpfs", 0), "a tmpfs");
    let name = text(&path("made"));
    let setup = must(call(Sys::fspick, [CWD, at(&name), 0]), "fspick");
    must(set(setup, "ro", None), "ro");
    must(command(setup, RECONFIGURE), "reconfigure");
    close(setup);
    expect(writing("made/file"), Some(EROFS), "a write");
    expect(&*options("made"), "rw,relatime", "the mount");
    must(umount(&path("made"), 0), "umount");
    let inside = text(&path("made"));
    let root = call(Sys::fspick, [CWD, at(&inside), 0]);
    expect(root, Err(EINVAL), "a directory that is no mount");
}

/// `open_tree` names a file, or copies the mount it is in, with those on it
/// if asked.
fn copied() {
    must(mount("tmpfs", &path("from"), "tmpfs", 0), "a tmpfs");
    for name in ["from/a", "from/sub"] {
        must(fs::create_dir(path(name)), name);
    }
    must(mount("tmpfs", &path("from/sub"), "tmpfs", 0), "a tmpfs");
    must(fs::write(path("from/sub/file"), "below"), "a file");

    expect(
        open_tree("from", AT_RECURSIVE),
        Err(EINVAL),
        "recursive alone",
    );
    let named = must(open_tree("from", 0), "open_tree");
    must(attach(named, "to"), "a move");
    expect(mount_at(&path("from")), None, "the old place");
    expect(
        fs::read_to_string(path("to/sub/file")).ok().as_deref(),
        Some("below"),
        "what was on it",
    );
    close(named);

    let alone = must(open_tree("to", OPEN_TREE_CLONE), "a copy");
    must(attach(alone, "from"), "attach");
    expect(mount_at(&path("from")).is_some(), true, "the copy");
    expect(mount_at(&path("from/sub")), None, "a mount on it");
    close(alone);
    must(umount(&path("from"), 0), "umount");

    let whole = OPEN_TREE_CLONE | AT_RECURSIVE;
    let tree = must(open_tree("to", whole), "a copy of all");
    must(umount(&path("to"), MNT_DETACH), "umount");
    must(attach(tree, "from"), "attach");
    expect(
        fs::read_to_string(path("from/sub/file")).ok().as_deref(),
        Some("below"),
        "what is on the copy",
    );
    close(tree);
    must(umount(&path("from"), MNT_DETACH), "umount");
}

fn attributes() {
    must(mount("tmpfs", &path("to"), "tmpfs", 0), "a tmpfs");
    for name in ["to/sub", "to/a"] {
        must(fs::create_dir(path(name)), name);
    }
    must(mount("tmpfs", &path("to/sub"), "tmpfs", 0), "a tmpfs");
    must(symlink("a", path("to/link")), "a link");

    must(setattr("to", 0, ATTR_RDONLY, 0, 0), "read-only");
    expect(writing("to/file"), Some(EROFS), "a write");
    expect(writing("to/sub/file"), None, "a write on it");
    let on = ATTR_RDONLY | ATTR_NOATIME | ATTR_NOSUID;
    must(setattr("to", AT_RECURSIVE, on, ATTR_ATIME, 0), "all of it");
    expect(writing("to/sub/file"), Some(EROFS), "a write on it");
    expect(&*options("to/sub"), "ro,nosuid,noatime", "the options");
    must(
        setattr("to", AT_RECURSIVE, 0, ATTR_RDONLY, MS_SHARED),
        "back",
    );
    expect(writing("to/file"), None, "a write");
    let written = must(fs::File::create(path("to/sub/file")), "a file");
    let busy = setattr("to", AT_RECURSIVE, ATTR_RDONLY, 0, 0);
    expect(busy, Err(EBUSY), "all of it with a file open for writing");
    expect(writing("to/file"), None, "a write to the rest");
    drop(written);
    let shared = mount_at(&path("to/sub")).and_then(|mount| mount.shared);
    expect(shared.is_some(), true, "a group of its own");

    expect(fs::read_dir(path("to/link")).is_ok(), true, "a link");
    must(setattr("to", 0, ATTR_NOSYMFOLLOW, 0, 0), "nosymfollow");
    let refused = fs::read_dir(path("to/link")).err();
    let refused = refused.and_then(|err| err.raw_os_error());
    expect(refused, Some(ELOOP), "a link not followed");
    expect(
        setattr("to", 0, ATTR_NOATIME, 0, 0),
        Err(EINVAL),
        "access time alone",
    );
    expect(
        setattr("to", 0, 1 << 40, 0, 0),
        Err(EINVAL),
        "an unknown bit",
    );
    expect(
        setattr("to/a", 0, ATTR_RDONLY, 0, 0),
        Err(EINVAL),
        "no mount",
    );
    expect(setattr("to/a", 0, 0, 0, 0), Ok(0), "nothing to do");
}

fn unprivileged() {
    cases::identity::isolated(|| {
        become_user(1000, 100, &[]);
        expect(fsopen("tmpfs"), Err(EPERM), "fsopen");
        expect(open_tree("to", OPEN_TREE_CLONE), Err(EPERM), "a copy");
        expect(open_tree("to", 0).is_ok(), true, "a name");
        expect(setattr("to", 0, 1, 0, 0), Err(EPERM), "attributes");
    });
    let empty = text("");
    let args = [CWD, at(&empty), AT_EMPTY_PATH];
    expect(
        call(Sys::open_tree, args).is_ok(),
        true,
        "the working directory",
    );
}

fn main() {
    let _ = fs::create_dir_all(HERE);
    inside(0, || {
        must(mount("tmpfs", HERE, "tmpfs", 0), "a tmpfs");
        for name in ["made", "from", "to"] {
            must(fs::create_dir(path(name)), name);
        }
        made();
        picked();
        copied();
        attributes();
        unprivileged();
    });
}
