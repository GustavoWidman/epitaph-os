//! Mounts whose files have the owners of a user namespace, which
//! `mount_setattr` makes with `MOUNT_ATTR_IDMAP`.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};

use crate::identity::{become_user, expect, install, isolated, run};
use crate::mount_fds::{attach, close};
use crate::namespaces::{inside, map_to_root, mount, mount_at, must, put, turns, umount, unshare};
use crate::namespaces::{CLONE_NEWUSER, MS_BIND, MS_PRIVATE};
use crate::overlays::{self, attribute, set_attribute};
use crate::raw::*;
use crate::sys;

const MOUNT_ATTR_RDONLY: u64 = 1;
const MOUNT_ATTR_IDMAP: u64 = 0x10_0000;
const OPEN_TREE_CLONE: u64 = 1;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_RECURSIVE: u64 = 0x8000;
const CAPS: &str = "security.capability";

/// The namespace file of kind `kind` of a process in a new user namespace
/// with `map` for its users and groups.
fn namespace(map: &str, kind: &str) -> File {
    namespace_with(&["uid_map", "gid_map"], map, kind)
}

/// [`namespace`] with `map` in `files` only.
fn namespace_with(files: &[&str], map: &str, kind: &str) -> File {
    let (ours, theirs) = turns();
    let child = sys::spawn(|| {
        must(unshare(CLONE_NEWUSER), "unshare");
        theirs.pass();
        0
    });
    ours.take();
    let process = child.to_string();
    for file in files {
        must(put(&process, file, map), file);
    }
    let ns = must(File::open(format!("/proc/{child}/ns/{kind}")), "its file");
    ours.give();
    expect(sys::wait(child), 0, "the process in the namespace");
    ns
}

/// The user 0 of the files is 10000, and the 999 after it follow.
pub fn owners() -> File {
    namespace("0 10000 1000", "user")
}

/// A copy of the mount `from` that is nowhere yet.
fn copy(from: &str) -> u64 {
    let from = text(from);
    let flags = OPEN_TREE_CLONE | AT_RECURSIVE;
    must(call(Sys::open_tree, [CWD, at(&from), flags]), "open_tree")
}

fn set(mount: u64, on: u64, off: u64, owners: u64) -> Result<u64, i32> {
    let (empty, attr) = (text(""), [on, off, 0, owners]);
    let args = [mount, at(&empty), AT_EMPTY_PATH, attr.as_ptr() as u64, 32];
    call(Sys::mount_setattr, args)
}

fn give(mount: u64, owners: &File) -> Result<u64, i32> {
    set(mount, MOUNT_ATTR_IDMAP, 0, owners.as_raw_fd() as u64)
}

/// Mounts `from` on `to` with other `owners`, as a container's storage does:
/// the call that gives them makes the mounts private too.
pub fn mount_with(from: &str, to: &str, owners: &File) {
    let tree = owned(from, owners);
    must(attach(tree, to), "move_mount");
    close(tree);
}

/// The same mount before it is anywhere, which only the descriptor has.
pub fn owned(from: &str, owners: &File) -> u64 {
    let tree = copy(from);
    let empty = text("");
    let attr = [MOUNT_ATTR_IDMAP, 0, MS_PRIVATE, owners.as_raw_fd() as u64];
    let flags = AT_EMPTY_PATH | AT_RECURSIVE;
    let args = [tree, at(&empty), flags, attr.as_ptr() as u64, 32];
    must(call(Sys::mount_setattr, args), "MOUNT_ATTR_IDMAP");
    tree
}

fn owner(path: &str) -> (u32, u32) {
    let meta = must(fs::symlink_metadata(path), path);
    (meta.uid(), meta.gid())
}

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

/// `dir/files` with the same files mounted at `dir/mnt`, where they belong
/// to others.
fn set_up(dir: &str) -> (String, String) {
    let (files, mnt) = (format!("{dir}/files"), format!("{dir}/mnt"));
    for name in [&files, &mnt] {
        must(fs::create_dir_all(name), name);
    }
    for (name, uid) in [("root", 0), ("five", 5), ("far", 5000)] {
        let path = format!("{files}/{name}");
        must(fs::write(&path, "data"), &path);
        must(chown(&path, Some(uid), Some(uid)), &path);
        let mode = fs::Permissions::from_mode(0o600);
        must(fs::set_permissions(&path, mode), &path);
    }
    mount_with(&files, &mnt, &owners());
    (files, mnt)
}

fn shown_and_checked(dir: &str) {
    let (files, mnt) = set_up(dir);
    expect(owner(&mnt), (10_000, 10_000), "the directory");
    expect(owner(&format!("{mnt}/five")), (10_005, 10_005), "a file");
    expect(owner(&format!("{mnt}/far")), (65534, 65534), "another's");
    expect(owner(&format!("{files}/five")), (5, 5), "where it is");
    let options = mount_at(&mnt).map(|mount| mount.options);
    let shown = options.unwrap_or_default();
    expect(shown.contains(",idmapped"), true, "its options");
    isolated(|| {
        become_user(10_005, 10_005, &[]);
        let file = format!("{mnt}/five");
        must(fs::write(&file, "mine"), "the owner's write");
        let other = error(fs::read(format!("{files}/five")));
        expect(other, Some(EACCES), "where others own it");
        expect(
            error(fs::read(format!("{mnt}/root"))),
            Some(EACCES),
            "root's",
        );
        let mode = fs::Permissions::from_mode(0o640);
        must(fs::set_permissions(&file, mode), "the owner's chmod");
    });
    // Root has no privileges over what belongs to nobody.
    let far = format!("{mnt}/far");
    expect(error(fs::read(&far)), Some(EACCES), "reading it");
    let write = error(File::options().write(true).open(&far));
    expect(write, Some(EACCES), "writing it");
    let mode = || fs::Permissions::from_mode(0o640);
    expect(
        error(fs::set_permissions(&far, mode())),
        Some(EOVERFLOW),
        "chmod",
    );
    expect(error(fs::remove_file(&far)), Some(EOVERFLOW), "unlink");
    let moved = error(fs::rename(&far, format!("{mnt}/near")));
    expect(moved, Some(EOVERFLOW), "rename");
    // Who rules the filesystem may give it an owner.
    let half = error(chown(&far, Some(10_001), None));
    expect(half, Some(EOVERFLOW), "a user and still no group");
    must(chown(&far, Some(10_001), Some(10_001)), "an owner for it");
    expect(owner(&far), (10_001, 10_001), "its owner");
    must(fs::read(&far), "reading what has an owner");
}

fn stored(dir: &str) {
    let (files, mnt) = set_up(dir);
    let file = format!("{mnt}/root");
    must(chown(&file, Some(10_007), None), "chown");
    expect(owner(&file), (10_007, 10_000), "the new owner");
    expect(owner(&format!("{files}/root")), (7, 0), "where it is");
    let outside = error(chown(&file, Some(7), None));
    expect(outside, Some(EOVERFLOW), "an owner without a name");
    expect(
        error(fs::write(format!("{mnt}/new"), "")),
        Some(EOVERFLOW),
        "a file of root's",
    );
    isolated(|| {
        // Who has no name there hears of that, not of missing rights.
        become_user(5, 5, &[]);
        let new = format!("{mnt}/new");
        let link = std::os::unix::fs::symlink("x", &new);
        let made = [error(fs::write(&new, "")), error(fs::create_dir(&new))];
        expect(made, [Some(EOVERFLOW); 2], "a file and a directory");
        expect(error(link), Some(EOVERFLOW), "a link");
    });
    let open = fs::Permissions::from_mode(0o2777);
    must(fs::set_permissions(&mnt, open), "chmod");
    isolated(|| {
        become_user(10_042, 10_043, &[]);
        must(fs::write(format!("{mnt}/new"), ""), "a file");
        must(fs::create_dir(format!("{mnt}/dir")), "a directory");
        must(
            std::os::unix::fs::symlink("x", format!("{mnt}/link")),
            "a link",
        );
    });
    for name in ["new", "dir", "link"] {
        expect(owner(&format!("{mnt}/{name}")), (10_042, 10_000), name);
        expect(owner(&format!("{files}/{name}")), (42, 0), name);
    }
}

/// Programs run as who owns them through the mount, with what their
/// capabilities are there.
fn programs(dir: &str) {
    let (files, mnt) = set_up(dir);
    let user = || become_user(10_005, 10_005, &[]);
    install(&format!("{files}/program"), 3, 4, 0o6755);
    let there = must(run(&format!("{mnt}/program"), user), "a program");
    expect(there.uids, [10_005, 10_003, 10_003, 10_003], "its user");
    expect(there.gids, [10_005, 10_004, 10_004, 10_004], "its group");
    install(&format!("{files}/nobodys"), 5000, 5000, 0o6755);
    let plain = must(run(&format!("{mnt}/nobodys"), user), "a program");
    expect(plain.uids, [10_005; 4], "the user of one nobody owns");

    // Version 2, of the root user of the one who reads it: CAP_CHOWN.
    let caps = |root: &str, flags: u8| {
        install(root, 0, 0, 0o755);
        let mut data = vec![flags, 0, 0, 2, 1, 0, 0, 0];
        data.resize(20, 0);
        data
    };
    let program = format!("{files}/capable");
    let data = caps(&program, 1);
    must(set_attribute(&program, CAPS, &data), "capabilities");
    let outside = must(run(&program, user), "a capable program");
    expect(outside.effective, 1, "its capabilities");
    // Through the mount their root is user 10000, who is root nowhere.
    let inside = must(run(&format!("{mnt}/capable"), user), "through it");
    expect(inside.effective, 0, "its capabilities");
    let read = must(attribute(&format!("{mnt}/capable"), CAPS), "reading them");
    let root = read.get(20..24).map(<[u8]>::to_vec);
    expect(root, Some(10_000u32.to_le_bytes().to_vec()), "their root");
}

fn refused(dir: &str) {
    let (files, mnt) = set_up(dir);
    let owners = owners();
    expect(
        give(copy(&mnt), &owners),
        Err(EPERM),
        "a mount that has some",
    );
    let tree = copy(&files);
    expect(set(tree, MOUNT_ATTR_IDMAP, 0, 999), Err(EBADF), "no file");
    let file = must(File::open(&files), "a file");
    expect(give(tree, &file), Err(EINVAL), "not a namespace");
    let net = must(File::open("/proc/self/ns/net"), "a namespace");
    expect(give(tree, &net), Err(EINVAL), "one of another kind");
    let own = must(File::open("/proc/self/ns/user"), "a namespace");
    expect(give(tree, &own), Err(EPERM), "the first one");
    for files in [&[][..], &["uid_map"], &["gid_map"]] {
        let half = namespace_with(files, "0 10000 1000", "user");
        let what = format!("one with {files:?} only");
        expect(give(tree, &half), Err(EINVAL), &what);
        // Whatever else is wrong with the mount.
        expect(give(copy(&mnt), &half), Err(EINVAL), &what);
    }
    let gone = set(tree, 0, MOUNT_ATTR_IDMAP, 0);
    expect(gone, Err(EINVAL), "taking them away");
    let both = MOUNT_ATTR_IDMAP | MOUNT_ATTR_RDONLY;
    let given = set(tree, both, 0, owners.as_raw_fd() as u64);
    must(given, "with another attribute");
    close(tree);
    let bound = format!("{dir}/bound");
    must(fs::create_dir(&bound), "a directory");
    must(mount(&mnt, &bound, "", MS_BIND), "a bind mount");
    expect(owner(&bound), (10_000, 10_000), "what it shows");
    let named = crate::namespaces::open_path(&files);
    expect(give(named, &owners), Err(EINVAL), "no mount's root");
    must(mount(&files, &files, "", MS_BIND), "a bind mount");
    let named = crate::namespaces::open_path(&files);
    expect(give(named, &owners), Err(EINVAL), "one in use");
    let proc = copy("/proc");
    expect(give(proc, &owners), Err(EINVAL), "one of /proc");
    must(umount(&bound, 0), "umount");
    isolated(|| {
        become_user(1000, 1000, &[]);
        must(call(Sys::prctl, [4, 1]), "dumpable");
        must(
            unshare(CLONE_NEWUSER | crate::namespaces::CLONE_NEWNS),
            "unshare",
        );
        map_to_root(1000, 1000);
        let own = must(File::open("/proc/self/ns/user"), "a namespace");
        let tree = copy(dir);
        expect(give(tree, &own), Err(EPERM), "another's filesystem");
        expect(give(tree, &owners), Err(EPERM), "another's namespace");
    });
}

/// The layers of a container that has its own users: its image as root's
/// files are, shown with the container's owners.
fn layers(dir: &str) {
    let layers = overlays::Layers::new(&format!("{dir}/layers"));
    layers.put("low1/etc/file", "low");
    must(chown(layers.at("low1/etc/file"), Some(5), Some(6)), "chown");
    let low = layers.at("low1");
    mount_with(&low, &low, &owners());
    for mine in ["upper", "work"] {
        must(chown(layers.at(mine), Some(10_000), Some(10_000)), "chown");
    }
    layers.mount("");
    let file = layers.at("merged/etc/file");
    expect(owner(&file), (10_005, 10_006), "a lower file");
    isolated(|| {
        become_user(10_005, 10_006, &[]);
        must(fs::write(&file, "new"), "its owner's write");
    });
    expect(owner(&file), (10_005, 10_006), "once it is copied");
    let copy = layers.at("upper/etc/file");
    expect(owner(&copy), (10_005, 10_006), "the copy");
    expect(
        owner(&layers.at("upper/etc")),
        (10_000, 10_000),
        "its directory",
    );
    layers.unmount();
    must(umount(&low, 0), "umount");
}

/// Checks the mounts of files in a new directory of `base`.
pub fn check(base: &str) {
    crate::identity::report_if_asked();
    let dir = format!("{base}/idmapped");
    type Check = fn(&str);
    let checks: [(&str, Check); 5] = [
        ("shown_and_checked", shown_and_checked),
        ("stored", stored),
        ("programs", programs),
        ("refused", refused),
        ("layers", layers),
    ];
    for (name, check) in checks {
        println!("{name}");
        inside(0, || check(&format!("{dir}/{name}")));
    }
    must(fs::remove_dir_all(&dir), "removing the files");
}
