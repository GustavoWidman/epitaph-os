//! Mounts held by descriptors: `open_tree`, `move_mount`, `fsopen` and its
//! relatives, and `mount_setattr`.

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt};

use cases::identity::{become_user, expect, isolated};
use cases::mount_fds::{self, close, command, fsmount, fsopen, set, CREATE, RECONFIGURE};
use cases::namespaces::*;
use cases::raw::{at, call, text, Sys, CWD, EBUSY, EINVAL, ELOOP, ENODEV, EPERM, EROFS};

const HERE: &str = "/tmp/mount_descriptors";

const OPEN_TREE_CLONE: u64 = 1;
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 4;
const MOVE_MOUNT_BENEATH: u64 = 0x200;
const AT_RECURSIVE: u64 = 0x8000;
const AT_EMPTY_PATH: u64 = 0x1000;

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
    mount_fds::attach(fd, &path(name))
}

fn setattr(name: &str, flags: u64, on: u64, off: u64, propagation: u64) -> Result<u64, i32> {
    let name = text(&path(name));
    let attr = [on, off, propagation, 0u64];
    let args = [CWD, at(&name), flags, attr.as_ptr() as u64, 32];
    call(Sys::mount_setattr, args)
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
    let bare = must(fsopen("overlay"), "fsopen");
    expect(command(bare, CREATE), Err(EINVAL), "without its layers");
    expect(set(bare, "ro", None), Err(EBUSY), "an option after it");
    expect(fsmount(bare, 0), Err(EINVAL), "a mount of nothing");
    close(bare);
}

/// What made a filesystem changes it once it is mounted, until a change
/// fails.
fn changed() {
    let setup = must(fsopen("tmpfs"), "fsopen");
    must(set(setup, "size", Some("1m")), "a size");
    must(command(setup, CREATE), "create");
    expect(command(setup, RECONFIGURE), Err(EBUSY), "a change too soon");
    let mount = must(fsmount(setup, 0), "fsmount");
    must(attach(mount, "made"), "attach");
    close(mount);
    expect(command(setup, CREATE), Err(EBUSY), "a second one");

    let large = || fs::write(path("made/file"), vec![1; 3 << 19]).is_ok();
    expect(large(), false, "a file too large");
    must(set(setup, "size", Some("2m")), "a size");
    must(command(setup, RECONFIGURE), "more room");
    expect(large(), true, "a file that fits");
    must(set(setup, "ro", None), "ro");
    must(command(setup, RECONFIGURE), "read-only");
    expect(writing("made/file"), Some(EROFS), "a write after that");
    expect(&*options("made"), "rw,relatime", "the mount");
    must(set(setup, "rw", None), "rw");
    must(command(setup, RECONFIGURE), "writable");

    let written = must(fs::File::create(path("made/file")), "a file");
    must(set(setup, "ro", None), "ro");
    expect(
        command(setup, RECONFIGURE),
        Err(EBUSY),
        "while it is written",
    );
    drop(written);
    expect(set(setup, "ro", None), Err(EBUSY), "after a failure");
    must(umount(&path("made"), 0), "umount");
    close(setup);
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
    let setup = must(call(Sys::fspick, [CWD, at(&name), 0]), "fspick");
    expect(fsmount(setup, 0), Err(EBUSY), "a mount of it");
    must(umount(&path("made"), 0), "umount of what is picked");
    must(
        command(setup, RECONFIGURE),
        "a change with nobody to see it",
    );
    close(setup);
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

/// `move_mount` below what is mounted, which then shows once the mount on
/// top goes.
fn beneath() {
    let put = |fd: u64, name: &str| {
        let (empty, to) = (text(""), text(&path(name)));
        let flags = MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_BENEATH;
        call(Sys::move_mount, [fd, at(&empty), CWD, at(&to), flags])
    };
    let new = |text: &str| {
        let setup = must(fsopen("tmpfs"), "fsopen");
        must(command(setup, CREATE), "create");
        let made = must(fsmount(setup, 0), "fsmount");
        close(setup);
        must(mount_fds::attach(made, &path("made")), "attach");
        must(fs::write(path("made/which"), text), "a file");
        made
    };
    let shown = |name: &str| fs::read_to_string(path(name)).unwrap_or_default();
    must(mount("tmpfs", &path("from"), "tmpfs", 0), "a tmpfs");
    for name in ["from/on", "from/sub"] {
        must(fs::create_dir(path(name)), name);
    }
    must(mount("tmpfs", &path("from/on"), "tmpfs", 0), "a tmpfs");
    must(fs::write(path("from/on/which"), "top"), "a file");

    let lower = new("below");
    expect(put(lower, "from/sub"), Err(EINVAL), "below no mount");
    must(put(lower, "from/on"), "below one");
    expect(mount_at(&path("made")), None, "the old place");
    expect(&*shown("from/on/which"), "top", "what is on top");
    let mounts = mounts_of("self");
    let there: Vec<_> = mounts
        .iter()
        .filter(|mount| mount.at == path("from/on"))
        .collect();
    expect(there.len(), 2, "the mounts there");
    let stacked = there[0].id == there[1].parent || there[1].id == there[0].parent;
    expect(stacked, true, "one is on the other");
    must(umount(&path("from/on"), 0), "umount");
    expect(&*shown("from/on/which"), "below", "what is left");
    expect(put(lower, "from/on"), Err(EINVAL), "below itself");
    close(lower);

    // Where the mount below has the one on top among its peers, a copy of
    // what goes in between would cover that.
    must(mount("", &path("from"), "", MS_SHARED), "shared");
    must(
        mount(&path("from"), &path("from/sub"), "", MS_BIND),
        "bound",
    );
    let lower = new("below");
    must(put(lower, "from/on"), "below a mount of a shared one");
    close(lower);
    let lower = new("below");
    must(put(lower, "from/sub"), "below a peer of what it is on");
    close(lower);
    must(umount(&path("from"), MNT_DETACH), "umount");
}

fn clone_with_attributes() {
    let name = text(&path("from"));
    let clone = |ptr, size| {
        call(
            Sys::open_tree_attr,
            [CWD, at(&name), OPEN_TREE_CLONE, ptr, size],
        )
    };
    let attr = [ATTR_RDONLY | ATTR_NOSUID, 0, 0, 0];
    let ptr = attr.as_ptr() as u64;
    assert_eq!(clone(0, 32), Err(EINVAL));
    assert_eq!(clone(ptr, 31), Err(EINVAL));
    assert_eq!(clone(1, 32), Err(cases::raw::EFAULT));
    close(clone(0, 0).unwrap());
    let reset = [0u64, 0x10_0000, 0, 0];
    let proc = text("/proc");
    assert_eq!(
        call(
            Sys::open_tree_attr,
            [CWD, at(&proc), OPEN_TREE_CLONE, reset.as_ptr() as u64, 32]
        ),
        Err(EINVAL)
    );
    let copy = clone(ptr, 32).unwrap();
    must(attach(copy, "to"), "attach read-only copy");
    close(copy);
    assert_eq!(writing("to/test"), Some(EROFS));
    assert_eq!(writing("from/test"), None);
    assert!(options("to").contains("nosuid"));
    must(umount(&path("to"), 0), "remove copy");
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

fn fresh_namespaces() {
    let name = text(&path("from"));
    fs::write(path("from/marker"), "inside").unwrap();
    let tree = |flags| call(Sys::open_tree_attr, [CWD, at(&name), flags, 0, 0]);
    assert_eq!(tree(3), Err(EINVAL));
    let ns = tree(2).unwrap();
    cases::identity::isolated(|| {
        call(Sys::setns, [ns, 0x2_0000]).unwrap();
        assert_eq!(fs::read_to_string("/marker").unwrap(), "inside");
    });
    close(ns);
    fs::remove_file(path("from/marker")).unwrap();
    cases::identity::isolated(|| {
        std::env::set_current_dir(HERE).unwrap();
        call(Sys::unshare, [0x10_0000]).unwrap();
        assert_eq!(std::env::current_dir().unwrap(), std::path::Path::new("/"));
        assert!(!fs::exists("/proc").unwrap());
    });
    let setup = fsopen("tmpfs").unwrap();
    command(setup, CREATE).unwrap();
    let ns = call(Sys::fsmount, [setup, 2, 0]).unwrap();
    close(setup);
    cases::identity::isolated(|| {
        call(Sys::setns, [ns, 0x2_0000]).unwrap();
        assert!(!fs::exists("/proc").unwrap());
        fs::write("/mark", b"inside").unwrap();
    });
    close(ns);
}

/// A mount of a namespace's file keeps the namespace, so it may not be moved
/// into that one, or into one made later: it would never go.
fn kept_namespace() {
    must(fs::write(path("place"), ""), "a file");
    let namespace = || must(fs::File::open("/proc/self/ns/mnt"), "a namespace");
    let enter = |to: &fs::File| {
        let args = [to.as_raw_fd() as u64, CLONE_NEWNS];
        must(call(Sys::setns, args), "setns");
    };
    let tree_of = |namespace: &fs::File| {
        let empty = text("");
        let flags = OPEN_TREE_CLONE | AT_EMPTY_PATH;
        let args = [namespace.as_raw_fd() as u64, at(&empty), flags];
        must(call(Sys::open_tree, args), "a tree")
    };
    isolated(|| {
        let first = namespace();
        must(unshare(CLONE_NEWNS), "unshare");
        let second = namespace();
        enter(&first);
        let tree = tree_of(&second);
        enter(&second);
        expect(attach(tree, "place"), Err(ELOOP), "one that keeps itself");
        must(unshare(CLONE_NEWNS), "unshare");
        expect(attach(tree, "place"), Err(ELOOP), "one made later");
        enter(&first);
        must(attach(tree, "place"), "the one made before");
        close(tree);
        must(umount(&path("place"), 0), "umount");
        let own = tree_of(&first);
        expect(attach(own, "place"), Err(ELOOP), "its own");
        close(own);
    });
}

fn main() {
    let _ = fs::create_dir_all(HERE);
    inside(0, || {
        must(mount("tmpfs", HERE, "tmpfs", 0), "a tmpfs");
        for name in ["made", "from", "to"] {
            must(fs::create_dir(path(name)), name);
        }
        fresh_namespaces();
        clone_with_attributes();
        made();
        changed();
        picked();
        copied();
        attributes();
        beneath();
        kept_namespace();
        unprivileged();
    });
}
