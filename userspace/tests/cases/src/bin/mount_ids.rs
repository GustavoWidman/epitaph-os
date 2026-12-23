//! `statmount` and `listmount`: mounts by ids that no other mount ever has.

use std::fs::{self, File};
use std::os::fd::AsRawFd;

use cases::handles::Handle;
use cases::identity::{become_user, expect};
use cases::idmapped_mounts::{mount_with, owners};
use cases::namespaces::{inside, mount, mount_at, must, umount, unshare};
use cases::raw::{at, call, text, Sys, CWD, EFAULT, EINVAL, ENOENT, EOVERFLOW, EPERM};

const STATX_MNT_ID_UNIQUE: u64 = 0x4000;

const SB_BASIC: u64 = 1;
const MNT_BASIC: u64 = 2;
const PROPAGATE_FROM: u64 = 4;
const MNT_ROOT: u64 = 8;
const MNT_POINT: u64 = 0x10;
const FS_TYPE: u64 = 0x20;
const MNT_NS_ID: u64 = 0x40;
const MNT_OPTS: u64 = 0x80;
const FS_SUBTYPE: u64 = 0x100;
const SB_SOURCE: u64 = 0x200;
const OPT_ARRAY: u64 = 0x400;
const MNT_UIDMAP: u64 = 0x2000;
const MNT_GIDMAP: u64 = 0x4000;
const ATTR_IDMAP: u64 = 0x10_0000;

const ROOT: u64 = u64::MAX;
const REVERSE: u64 = 1;
const MANY: usize = 300;

const ATTR_RDONLY: u64 = 1;
const ATTR_NOSUID: u64 = 2;
const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_SYNCHRONOUS: u64 = 16;
const MS_REMOUNT: u64 = 32;
const MS_DIRSYNC: u64 = 128;
const MS_BIND: u64 = 4096;
const MS_SLAVE: u64 = 1 << 19;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SHARED: u64 = 1 << 20;
const CLONE_NEWNS: u64 = 0x2_0000;
const NS_GET_MNTNS_ID: u64 = 0x8008_b705;

/// The fixed part of `struct statmount`.
const HEAD: usize = 512;

const HERE: &str = "/tmp/mount_ids";

fn path(name: &str) -> String {
    format!("{HERE}/{name}")
}

/// The id `statx` gives the mount `path` is on.
fn id(path: &str) -> u64 {
    let (path, mut statx) = (text(path), [0u64; 32]);
    let buf = statx.as_mut_ptr() as u64;
    must(
        call(Sys::statx, [CWD, at(&path), 0, STATX_MNT_ID_UNIQUE, buf]),
        "statx",
    );
    expect(
        statx[0] & STATX_MNT_ID_UNIQUE,
        STATX_MNT_ID_UNIQUE,
        "its mask",
    );
    statx[18]
}

/// `statx` says that a file is the root of a mount, and that it knows when
/// one is not.
fn roots() {
    const MOUNT_ROOT: u64 = 0x2000;
    let told = |path: &str| {
        let (name, mut statx) = (text(path), [0u64; 32]);
        let buf = statx.as_mut_ptr() as u64;
        must(call(Sys::statx, [CWD, at(&name), 0, 0, buf]), "statx");
        let (attributes, known) = (statx[1], statx[7]);
        expect(known & MOUNT_ROOT, MOUNT_ROOT, "what statx knows");
        attributes & MOUNT_ROOT != 0
    };
    expect(told(HERE), true, "the root of a mount");
    expect(told(&path("made")), false, "a directory in it");
}

/// `name_to_handle_at` tells the id of the mount that `statx` does.
fn beside_a_handle() {
    const AT_HANDLE_MNT_ID_UNIQUE: u64 = 1;
    let (name, mut handle, mut told) = (path("made"), Handle::with_room(128), 0u64);
    let place = text(&name);
    let args = [
        CWD,
        at(&place),
        (&raw mut handle) as u64,
        (&raw mut told) as u64,
        AT_HANDLE_MNT_ID_UNIQUE,
    ];
    must(call(Sys::name_to_handle_at, args), "name_to_handle_at");
    expect(told, id(&name), "the id beside a handle");
}

fn request(id: u64, param: u64, ns: u64) -> [u64; 4] {
    [32, id, param, ns]
}

struct Found(Vec<u8>);

impl Found {
    fn word(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
    }

    fn half(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.0[at..at + 4].try_into().unwrap())
    }

    fn mask(&self) -> u64 {
        self.word(8)
    }

    /// The text whose place is at `at`.
    fn text(&self, at: usize) -> &str {
        let rest = &self.0[HEAD + self.half(at) as usize..];
        let end = rest.iter().position(|&byte| byte == 0).unwrap();
        std::str::from_utf8(&rest[..end]).unwrap()
    }
}

fn stat_in(id: u64, mask: u64, ns: u64, room: usize) -> Result<Found, i32> {
    let request = request(id, mask, ns);
    let mut buf = vec![0u8; room];
    let args = [
        request.as_ptr() as u64,
        buf.as_mut_ptr() as u64,
        room as u64,
        0,
    ];
    call(Sys::statmount, args)?;
    let found = Found(buf);
    if room >= HEAD {
        let size = found.half(0) as usize;
        expect(size >= HEAD && size <= room, true, "its size");
    }
    Ok(found)
}

fn stat(id: u64, mask: u64) -> Found {
    must(stat_in(id, mask, 0, 4096), "statmount")
}

fn list_in(id: u64, after: u64, ns: u64, room: usize, flags: u64) -> Result<Vec<u64>, i32> {
    let request = request(id, after, ns);
    let mut ids = vec![0u64; room];
    let args = [
        request.as_ptr() as u64,
        ids.as_mut_ptr() as u64,
        room as u64,
        flags,
    ];
    let found = call(Sys::listmount, args)?;
    ids.truncate(found as usize);
    Ok(ids)
}

fn list(id: u64) -> Vec<u64> {
    must(list_in(id, 0, 0, 64, 0), "listmount")
}

fn described() {
    let made = path("made");
    must(
        mount("from here", &made, "tmpfs", MS_NOSUID | MS_RDONLY),
        "a tmpfs",
    );
    let old = mount_at(&made).unwrap();
    let parent = mount_at(HERE).unwrap();
    let found = stat(
        id(&made),
        SB_BASIC | MNT_BASIC | MNT_ROOT | MNT_POINT | FS_TYPE | SB_SOURCE,
    );
    expect(
        found.mask(),
        SB_BASIC | MNT_BASIC | MNT_ROOT | MNT_POINT | FS_TYPE | SB_SOURCE,
        "what there is",
    );
    expect(found.word(24), 0x0102_1994, "its magic number");
    expect(found.half(32), 1, "its filesystem's flags");
    expect(found.word(40), id(&made), "its id");
    expect(found.word(48), id(HERE), "the id of what it is on");
    expect(found.half(56).into(), old.id, "its id in mountinfo");
    expect(found.half(60).into(), parent.id, "and the parent's");
    expect(found.word(64), ATTR_RDONLY | ATTR_NOSUID, "its attributes");
    expect(found.word(72), MS_PRIVATE, "its propagation");
    expect(found.text(36), "tmpfs", "its type");
    expect(found.text(104), "/", "the part it shows");
    expect(found.text(108), &made, "its place");
    expect(found.text(124), "from here", "its source");
    must(umount(&made, 0), "umount");

    // Only what there is to say is marked as said.
    let root = stat(id(HERE), PROPAGATE_FROM | FS_SUBTYPE | MNT_NS_ID);
    expect(root.mask(), PROPAGATE_FROM | MNT_NS_ID, "what there is");
    expect(root.word(112) != 0, true, "its namespace has an id");
}

/// The flags of a filesystem that is synchronous.
fn synchronous() {
    let made = path("made");
    let flags = || u64::from(stat(id(&made), SB_BASIC).half(32));
    must(
        mount("none", &made, "tmpfs", MS_SYNCHRONOUS | MS_DIRSYNC),
        "a tmpfs",
    );
    expect(flags(), MS_SYNCHRONOUS | MS_DIRSYNC, "its flags");
    must(mount("none", &made, "none", MS_REMOUNT), "a remount");
    expect(flags(), MS_DIRSYNC, "its flags after a remount");
    must(umount(&made, 0), "umount");
}

fn options() {
    let made = path("made");
    let (source, target, kind) = (text("none"), text(&made), text("tmpfs"));
    let data = text("mode=700,uid=5");
    let args = [at(&source), at(&target), at(&kind), 0, at(&data)];
    must(call(Sys::mount, args), "a tmpfs with options");
    let found = stat(id(&made), MNT_OPTS | OPT_ARRAY);
    let options: Vec<&str> = found.text(4).split(',').collect();
    expect(options.contains(&"mode=700"), true, "mode");
    expect(options.contains(&"uid=5"), true, "uid");
    expect(found.half(128) as usize, options.len(), "their number");
    expect(found.text(132), options[0], "the first one");
    must(umount(&made, 0), "umount");
}

/// Whose the files of an ID-mapped mount are.
fn mapped() {
    let (one, other) = (path("made"), path("other"));
    mount_with(&one, &other, &owners());
    let found = stat(id(&other), MNT_BASIC | MNT_UIDMAP | MNT_GIDMAP);
    let all = MNT_BASIC | MNT_UIDMAP | MNT_GIDMAP;
    expect(found.mask(), all, "what there is");
    expect(found.word(64), ATTR_IDMAP, "its attributes");
    expect((found.half(152), found.half(160)), (1, 1), "the ranges");
    expect(found.text(156), "0 10000 1000", "its users");
    expect(found.text(164), "0 10000 1000", "its groups");
    must(umount(&other, 0), "umount");
}

fn shared() {
    let (one, other) = (path("made"), path("other"));
    must(mount("none", &one, "tmpfs", 0), "a tmpfs");
    must(mount("", &one, "", MS_SHARED), "shared");
    must(mount(&one, &other, "", MS_BIND), "bound");
    must(mount("", &other, "", MS_SLAVE), "a slave");
    let source = stat(id(&one), MNT_BASIC);
    expect(
        source.word(72),
        MS_SHARED,
        "the propagation of a shared mount",
    );
    expect(
        source.word(80),
        mount_at(&one).unwrap().shared.unwrap(),
        "its group",
    );
    let slave = stat(id(&other), MNT_BASIC | PROPAGATE_FROM);
    expect(slave.word(72), MS_SLAVE, "that of a slave");
    expect(slave.word(88), source.word(80), "its master");
    expect(slave.word(96), source.word(80), "where from");
    must(umount(&one, 0), "umount");
    must(umount(&other, 0), "umount");
}

fn listed() {
    let before = list(id(HERE));
    expect(before, vec![], "nothing on it");
    let (one, other) = (path("made"), path("other"));
    must(mount("none", &one, "tmpfs", 0), "a tmpfs");
    must(fs::create_dir(path("made/deep")), "mkdir");
    must(mount("none", &path("made/deep"), "tmpfs", 0), "one on it");
    must(mount("none", &other, "tmpfs", 0), "another");
    let all = [&one, &path("made/deep"), &other].map(|at| id(at));
    expect(list(id(HERE)), all.to_vec(), "all below, in order");
    expect(list(all[0]), vec![all[1]], "all below one");
    let some = |after, room, flags| list_in(id(HERE), after, 0, room, flags);
    expect(some(0, 2, 0), Ok(all[..2].to_vec()), "the first two");
    expect(some(all[1], 2, 0), Ok(all[2..].to_vec()), "those after");
    let reversed = vec![all[2], all[1], all[0]];
    expect(some(0, 8, REVERSE), Ok(reversed), "from the last");
    expect(some(all[1], 8, REVERSE), Ok(vec![all[0]]), "those before");
    let everything = list(ROOT);
    let table = cases::namespaces::mounts_of("self");
    expect(everything.len(), table.len(), "as many as mountinfo has");
    for path in [path("made/deep"), one, other] {
        must(umount(&path, 0), "umount");
    }
}

/// More mounts than the kernel looks at in one go.
fn many_listed() {
    let made = path("made");
    for _ in 0..MANY {
        must(mount("none", &made, "tmpfs", 0), "a tmpfs");
    }
    let all = list_in(id(HERE), 0, 0, 2 * MANY, 0).unwrap();
    expect(all.len(), MANY, "all of many");
    expect(all.is_sorted(), true, "in order");
    let some = |after, room, flags| list_in(id(HERE), after, 0, room, flags);
    let part = all[10..210].to_vec();
    expect(some(all[9], 200, 0), Ok(part.clone()), "a part of many");
    let reversed: Vec<u64> = part.into_iter().rev().collect();
    expect(some(all[210], 200, REVERSE), Ok(reversed), "from its end");
    let reversed: Vec<u64> = all.iter().rev().copied().collect();
    expect(some(0, 2 * MANY, REVERSE), Ok(reversed), "from the last");
    for _ in 0..MANY {
        must(umount(&made, 0), "umount");
    }
}

fn refused() {
    let here = id(HERE);
    let last = *list(ROOT).last().unwrap();
    let place = mount_at(HERE).unwrap();
    let error = |id, mask, ns, room| stat_in(id, mask, ns, room).map(|_| ());
    expect(error(last + 1000, 0, 0, HEAD), Err(ENOENT), "no such mount");
    expect(error(place.id, 0, 0, HEAD), Err(EINVAL), "a mountinfo id");
    expect(error(here, MNT_POINT, 0, HEAD), Err(EOVERFLOW), "no room");
    expect(error(here, MNT_BASIC, 0, 8), Ok(()), "room for a start");
    expect(
        error(here, 0, 1 << 60, HEAD),
        Err(ENOENT),
        "no such namespace",
    );
    expect(
        call(Sys::statmount, [0, 0, 0, 0]),
        Err(EFAULT),
        "no request",
    );
    let short = [8u64, here, 0, 0];
    expect(
        call(Sys::statmount, [short.as_ptr() as u64, 0, 0, 0]),
        Err(EINVAL),
        "a short request",
    );
    expect(
        call(
            Sys::statmount,
            [request(here, 0, 0).as_ptr() as u64, 0, 0, 1],
        ),
        Err(EINVAL),
        "flags",
    );
    let nothing = list_in(last + 1000, 0, 0, 8, 0);
    expect(nothing, Err(ENOENT), "the mounts on no mount");
    expect(list_in(here, 1, 0, 8, 0), Err(EINVAL), "after an old id");
    expect(
        list_in(here, 0, 0, 8, 2),
        Err(EINVAL),
        "a flag there is not",
    );
}

/// Another namespace is for who may administer it, and a mount outside the
/// root for who may administer the own one.
fn others() {
    let file = must(File::open("/proc/self/ns/mnt"), "the namespace");
    let mut ns = 0u64;
    let args = [file.as_raw_fd() as u64, NS_GET_MNTNS_ID, &raw mut ns as u64];
    must(call(Sys::ioctl, args), "NS_GET_MNTNS_ID");
    let there = id(HERE);
    expect(stat(there, MNT_NS_ID).word(112), ns, "the namespace's id");
    must(unshare(CLONE_NEWNS), "unshare");
    expect(stat_in(there, 0, 0, HEAD).err(), Some(ENOENT), "here");
    expect(stat_in(there, 0, ns, HEAD).err(), None, "there");
    expect(list_in(ROOT, 0, ns, 64, 0).is_ok(), true, "its mounts");
    let by_descriptor = |ns| {
        let request = [32 | (file.as_raw_fd() as u64) << 32, there, 0, ns];
        let mut buf = [0u8; HEAD];
        let args = [request.as_ptr() as u64, buf.as_mut_ptr() as u64, 512, 0];
        call(Sys::statmount, args)
    };
    expect(by_descriptor(0), Ok(0), "there, by a descriptor");
    expect(by_descriptor(ns), Err(EINVAL), "by both");

    let outside = id("/");
    let root = text(HERE);
    must(call(Sys::chroot, [at(&root)]), "chroot");
    expect(stat_in(outside, 0, 0, HEAD).err(), None, "root sees out");
    become_user(1000, 1000, &[]);
    expect(stat_in(outside, 0, 0, HEAD).err(), Some(EPERM), "a user");
    expect(stat_in(there, 0, ns, HEAD).err(), Some(EPERM), "nor there");
    expect(list_in(ROOT, 0, ns, 8, 0), Err(ENOENT), "nor its mounts");
}

fn main() {
    must(fs::create_dir_all(HERE), "mkdir");
    inside(0, || {
        must(mount("none", HERE, "tmpfs", 0), "a tmpfs");
        for name in ["made", "other"] {
            must(fs::create_dir(path(name)), "mkdir");
        }
        roots();
        beside_a_handle();
        described();
        synchronous();
        options();
        mapped();
        shared();
        listed();
        many_listed();
        refused();
        others();
    });
    must(fs::remove_dir(HERE), "rmdir");
}
