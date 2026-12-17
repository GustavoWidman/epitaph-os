//! What somebody else's links, files and FIFOs in a directory that many may
//! write can be used for, with each value of `/proc/sys/fs/protected_*`.

use std::ffi::c_int;
use std::fs::{self, Permissions};
use std::os::unix::fs::{lchown, symlink, PermissionsExt};

use cases::fail;
use cases::identity::{
    become_user, become_user_with, cap, expect, isolated, must, Done, CAP_FOWNER,
};
use cases::raw::{at, call, text, Sys, CWD, EACCES, EEXIST, EINVAL, EISDIR, EPERM};
use cases::sys;

const DIR: &str = "/tmp/shared_dirs";
/// The owner of most entries, who does not own the directories.
const OWNER: u32 = 1000;
const OTHER: u32 = 1001;
/// The group that may write `by_group`.
const GROUP: u32 = 50;

const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_NONBLOCK: u64 = 0o4000;
const AT_SYMLINK_FOLLOW: u64 = 0x400;

const S_IFCHR: u64 = 0o020000;
const S_IFIFO: u64 = 0o010000;
const NULL_DEVICE: u64 = 0x103;

const SETTINGS: [&str; 4] = ["symlinks", "hardlinks", "fifos", "regular"];

fn setting(name: &str) -> String {
    format!("/proc/sys/fs/protected_{name}")
}

/// Gives every setting the value `value`, or its highest if that is lower.
fn protect(value: u32) {
    for name in SETTINGS {
        let most = if name.ends_with("links") { 1 } else { 2 };
        let name = setting(name);
        must(fs::write(&name, value.min(most).to_string()), &name);
    }
}

fn path(name: &str) -> String {
    format!("{DIR}/{name}")
}

fn open(name: &str, flags: u64) -> Done {
    let name = text(&path(name));
    let fd = call(Sys::openat, [CWD, at(&name), flags, 0o644])?;
    // SAFETY: the descriptor was just opened here.
    unsafe { sys::close(fd as c_int) };
    Ok(0)
}

/// Gives the file `name` another name, and takes that away again.
fn link(name: &str, flags: u64) -> Done {
    let (from, to) = (text(&path(name)), text(&path("open/linked")));
    let done = call(Sys::linkat, [CWD, at(&from), CWD, at(&to), flags]);
    if done.is_ok() {
        must(call(Sys::unlinkat, [CWD, at(&to), 0]), "unlinkat");
    }
    done
}

fn give(name: &str, owner: u32) {
    must(lchown(path(name), Some(owner), Some(owner)), name);
}

fn mode(name: &str, mode: u32) {
    let set = fs::set_permissions(path(name), Permissions::from_mode(mode));
    must(set, name);
}

fn file(name: &str, owner: u32, permissions: u32) {
    must(fs::write(path(name), b"content"), name);
    give(name, owner);
    mode(name, permissions);
}

fn node(name: &str, kind: u64, device: u64) {
    let named = text(&path(name));
    must(
        call(Sys::mknodat, [CWD, at(&named), kind | 0o666, device]),
        name,
    );
    give(name, OWNER);
    mode(name, 0o666);
}

fn link_to(target: &str, name: &str, owner: u32) {
    must(symlink(path(target), path(name)), name);
    give(name, owner);
}

/// `sticky` is like `/tmp`, `open` is not sticky, and `by_group` is sticky
/// and open to a group only. All are root's.
fn set_up() {
    let _ = fs::remove_dir_all(DIR);
    for (name, permissions) in [
        ("", 0o755),
        ("sticky", 0o1777),
        ("open", 0o777),
        ("by_group", 0o1770),
        ("directory", 0o755),
    ] {
        must(fs::create_dir(path(name)), name);
        mode(name, permissions);
    }
    must(lchown(path("by_group"), None, Some(GROUP)), "by_group");
    file("directory/target", 0, 0o666);

    for dir in ["sticky", "open"] {
        link_to("directory/target", &format!("{dir}/link"), OWNER);
        link_to("directory", &format!("{dir}/way"), OWNER);
        link_to("directory/target", &format!("{dir}/of_root"), 0);
    }
    link_to("sticky/link", "open/to_link", OTHER);
    link_to("sticky/way/target", "open/through_link", OTHER);

    for dir in ["sticky", "open", "by_group"] {
        file(&format!("{dir}/file"), OWNER, 0o666);
        file(&format!("{dir}/file_of_root"), 0, 0o666);
        node(&format!("{dir}/fifo"), S_IFIFO, 0);
        node(&format!("{dir}/null"), S_IFCHR, NULL_DEVICE);
        must(fs::create_dir(path(&format!("{dir}/inner"))), dir);
        give(&format!("{dir}/inner"), OWNER);
    }
    file("open/readable", OWNER, 0o644);
    file("open/set_uid", OWNER, 0o4666);
    file("open/set_gid", OWNER, 0o2676);
    file("open/locking", OWNER, 0o2666);
}

fn as_user(uid: u32, test: impl FnOnce()) {
    isolated(|| {
        if uid != 0 {
            become_user(uid, uid, &[GROUP]);
        }
        test();
    });
}

/// Who follows which symlink.
fn symlinks(is_on: bool) {
    let refused = if is_on { Err(EACCES) } else { Ok(0) };
    for user in [OTHER, 0] {
        as_user(user, || {
            for (name, flags) in [
                ("sticky/link", 0),
                ("sticky/link", O_WRONLY | O_CREAT),
                ("sticky/way", 0),
                ("sticky/way/", 0),
                ("open/to_link", 0),
            ] {
                expect(open(name, flags), refused, &format!("{name} for {user}"));
            }
            let seen = fs::metadata(path("sticky/link")).map(|_| 0);
            let seen = seen.map_err(|err| err.raw_os_error().unwrap_or(0));
            expect(seen, refused, "stat of what a link leads to");
            for name in [
                "sticky/of_root",
                "sticky/way/target",
                "open/link",
                "open/way/",
                "open/through_link",
            ] {
                expect(open(name, 0), Ok(0), &format!("{name} for {user}"));
            }
            must(fs::read_link(path("sticky/link")), "readlink");
            must(fs::symlink_metadata(path("sticky/link")), "lstat");
        });
    }
    as_user(OWNER, || {
        expect(open("sticky/link", 0), Ok(0), "a link of one's own");
        expect(open("sticky/way/", 0), Ok(0), "a way of one's own");
    });
}

/// Who gives which file another name.
fn hard_links(is_on: bool) {
    let refused = if is_on { Err(EPERM) } else { Ok(0) };
    let dangerous = [
        "open/readable",
        "open/set_uid",
        "open/set_gid",
        "open/fifo",
        "open/null",
        "open/link",
    ];
    let safe = ["open/file", "open/locking", "sticky/file"];
    as_user(OTHER, || {
        for name in dangerous {
            expect(link(name, 0), refused, name);
        }
        for name in safe {
            expect(link(name, 0), Ok(0), name);
        }
        let followed = link("open/link", AT_SYMLINK_FOLLOW);
        expect(followed, Ok(0), "what a link leads to");
    });
    for user in [OWNER, 0] {
        as_user(user, || {
            for name in dangerous {
                expect(link(name, 0), Ok(0), &format!("{name} for {user}"));
            }
        });
    }
    isolated(|| {
        become_user_with(OTHER, OTHER, &[], cap(CAP_FOWNER));
        expect(link("open/readable", 0), Ok(0), "with CAP_FOWNER");
    });
}

/// Who opens what somebody else made, when a file of their own would do.
fn creations(level: u32) {
    let refused = |above: u32| match level > above {
        true => Err(EACCES),
        false => Ok(0),
    };
    for user in [OTHER, 0] {
        as_user(user, || {
            let write = O_RDWR | O_NONBLOCK;
            let create = write | O_CREAT;
            for name in ["file", "fifo"] {
                let shared = format!("sticky/{name}");
                expect(open(&shared, create), refused(0), &shared);
                expect(open(&shared, write), Ok(0), "without O_CREAT");
                let by_group = format!("by_group/{name}");
                expect(open(&by_group, create), refused(1), &by_group);
                let open_to_all = format!("open/{name}");
                expect(open(&open_to_all, create), Ok(0), &open_to_all);
            }
            let device = open("sticky/null", create);
            expect(device, Err(EACCES), "a device, whatever the settings");
            expect(open("by_group/null", create), Ok(0), "a device for a group");
            expect(open("sticky/file_of_root", create), Ok(0), "root's file");
            let inner = open("sticky/inner", O_CREAT);
            expect(inner, Err(EISDIR), "a directory");
            let alone = open("sticky/file", create | O_EXCL);
            expect(alone, Err(EEXIST), "with O_EXCL");
        });
    }
    as_user(OWNER, || {
        for name in ["sticky/file", "sticky/fifo", "sticky/null", "by_group/file"] {
            let opened = open(name, O_RDWR | O_NONBLOCK | O_CREAT);
            expect(opened, Ok(0), &format!("{name}, one's own"));
        }
    });
}

fn values() {
    for name in SETTINGS {
        let most = if name.ends_with("links") { 1 } else { 2 };
        let name = setting(name);
        let before = must(fs::read_to_string(&name), &name);
        let over = fs::write(&name, (most + 1).to_string());
        let over = over.map_err(|err| err.raw_os_error());
        expect(over, Err(Some(EINVAL)), &format!("{} in {name}", most + 1));
        let after = must(fs::read_to_string(&name), &name);
        expect(after, before, &name);
    }
}

fn main() {
    let before = SETTINGS.map(|name| must(fs::read_to_string(setting(name)), name));
    if before.iter().any(|value| value.trim() != "0") {
        fail(format!("the kernel starts with {before:?}"));
    }
    set_up();
    values();
    for level in 0..=2 {
        protect(level);
        symlinks(level > 0);
        hard_links(level > 0);
        creations(level);
    }
    protect(0);
    let _ = fs::remove_dir_all(DIR);
}
