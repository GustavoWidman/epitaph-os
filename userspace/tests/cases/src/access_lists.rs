//! POSIX access control lists, on whatever filesystem a directory is of: who
//! may set one and what makes one, whom one lets do what, how it and the mode
//! follow each other, what new files get, and whose ids are in it.

use std::fs::{self, File, Permissions};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, symlink, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use crate::identity::{become_user, become_user_with, cap, expect, install, isolated, must, run};
use crate::identity::{CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_FSETID, GROUP, USER};
use crate::idmapped_mounts::{mount_with, owners};
use crate::namespaces::{inside, CLONE_NEWUSER};
use crate::raw::*;

pub const ACCESS: &str = "system.posix_acl_access";
pub const DEFAULT: &str = "system.posix_acl_default";

const USER_OBJ: u16 = 1;
const NAMED_USER: u16 = 2;
const GROUP_OBJ: u16 = 4;
const NAMED_GROUP: u16 = 8;
const MASK: u16 = 16;
const OTHER: u16 = 32;
/// The id of an entry that names nobody.
const NO_ID: u32 = u32::MAX;

const XATTR_CREATE: u64 = 1;
const XATTR_REPLACE: u64 = 2;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_EACCESS: u64 = 0x200;

type Entry = (u16, u16, u32);

/// The value of an attribute that holds `entries`.
pub fn value(entries: &[Entry]) -> Vec<u8> {
    let mut value = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        value.extend(tag.to_le_bytes());
        value.extend(perm.to_le_bytes());
        value.extend(id.to_le_bytes());
    }
    value
}

/// A list that gives the owner, the group and the others what `mode` says,
/// `named` what their entries say, and nobody but the first and the last more
/// than `mask`.
pub fn list(mode: u16, named: &[Entry], mask: u16) -> Vec<u8> {
    let mut entries = vec![
        (USER_OBJ, mode >> 6 & 7, NO_ID),
        (GROUP_OBJ, mode >> 3 & 7, NO_ID),
        (MASK, mask, NO_ID),
        (OTHER, mode & 7, NO_ID),
    ];
    entries.extend(named);
    entries.sort_by_key(|entry| entry.0);
    value(&entries)
}

/// The list that says what `mode` does.
fn minimal(mode: u16) -> Vec<u8> {
    value(&[
        (USER_OBJ, mode >> 6 & 7, NO_ID),
        (GROUP_OBJ, mode >> 3 & 7, NO_ID),
        (OTHER, mode & 7, NO_ID),
    ])
}

pub fn set(path: &str, name: &str, value: &[u8]) -> Result<u64, i32> {
    crate::overlays::set_attribute(path, name, value)
}

pub fn get(path: &str, name: &str) -> Result<Vec<u8>, i32> {
    crate::overlays::attribute(path, name)
}

fn remove(path: &str, name: &str) -> Result<u64, i32> {
    let (path, name) = (text(path), text(name));
    call(Sys::lremovexattr, [at(&path), at(&name)])
}

/// The names of the attributes of `path`.
fn names(path: &str) -> Vec<String> {
    let (path, mut names) = (text(path), vec![0u8; 4096]);
    let args = [at(&path), names.as_mut_ptr() as u64, names.len() as u64];
    names.truncate(must(call(Sys::llistxattr, args), "llistxattr") as usize);
    let names = names
        .split(|&byte| byte == 0)
        .filter(|name| !name.is_empty());
    names
        .map(|name| String::from_utf8_lossy(name).into())
        .collect()
}

pub fn mode(path: &str) -> u32 {
    must(fs::symlink_metadata(path), path).mode() & 0o7777
}

fn chmod(path: &str, mode: u32) {
    must(
        fs::set_permissions(path, Permissions::from_mode(mode)),
        path,
    );
}

fn umask(mask: u64) {
    must(call(Sys::umask, [mask]), "umask");
}

fn file(path: &str, mode: u32) {
    must(fs::write(path, "data"), path);
    chmod(path, mode);
}

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

/// The error of opening `path` to use it in the ways `may` says: 4 to read it
/// and 2 to write it.
fn open(path: &str, may: u16) -> Option<i32> {
    let (read, write) = (may & 4 != 0, may & 2 != 0);
    error(File::options().read(read).write(write).open(path))
}

/// The answer of `faccessat2` for the effective ids.
fn access(path: &str, may: u16) -> Result<u64, i32> {
    let path = text(path);
    call(Sys::faccessat2, [CWD, at(&path), may.into(), AT_EACCESS])
}

/// Which lists there are and who sets them.
fn values(dir: &str) {
    let path = format!("{dir}/file");
    file(&path, 0o640);
    let named = [(NAMED_USER, 6, 5), (NAMED_GROUP, 4, 6)];
    let whole = list(0o640, &named, 6);
    expect(
        get(&path, ACCESS),
        Err(ENODATA),
        "a list before there is one",
    );
    expect(remove(&path, ACCESS), Ok(0), "to remove what is not there");
    expect(set(&path, ACCESS, &whole), Ok(0), "a list");
    expect(get(&path, ACCESS).as_ref(), Ok(&whole), "that list");
    expect(names(&path).contains(&ACCESS.into()), true, "its name");
    expect(remove(&path, ACCESS), Ok(0), "to remove it");
    expect(get(&path, ACCESS), Err(ENODATA), "a list that went");
    expect(names(&path).contains(&ACCESS.into()), false, "its name");

    let entries = [
        (USER_OBJ, 6, NO_ID),
        (NAMED_USER, 4, 9),
        (NAMED_USER, 2, 3),
        (NAMED_USER, 1, 9),
        (GROUP_OBJ, 4, NO_ID),
        (NAMED_GROUP, 4, 3),
        (MASK, 6, NO_ID),
        (OTHER, 0, NO_ID),
    ];
    let odd = value(&entries);
    expect(
        set(&path, ACCESS, &odd),
        Ok(0),
        "ids twice and in any order",
    );
    expect(
        get(&path, ACCESS),
        Ok(odd),
        "the entries as they were given",
    );
    for missing in [0, 4, 6, 7] {
        let mut entries = entries.to_vec();
        let (tag, ..) = entries.remove(missing);
        let what = format!("a list without entry {tag}");
        expect(set(&path, ACCESS, &value(&entries)), Err(EINVAL), &what);
    }
    for at in 0..entries.len() - 1 {
        let mut entries = entries;
        let tags = (entries[at].0, entries[at + 1].0);
        entries.swap(at, at + 1);
        let want = if tags.0 == tags.1 { Ok(0) } else { Err(EINVAL) };
        let what = format!("entries {tags:?} the other way round");
        expect(set(&path, ACCESS, &value(&entries)), want, &what);
    }
    for at in 0..entries.len() {
        let with = |entry: Entry| {
            let mut entries = entries;
            entries[at] = entry;
            set(&path, ACCESS, &value(&entries))
        };
        let (tag, perm, _) = entries[at];
        let names_one = tag == NAMED_USER || tag == NAMED_GROUP;
        let nobody = if names_one { Err(EINVAL) } else { Ok(0) };
        let what = |what: &str| format!("entry {tag} with {what}");
        expect(
            with((tag, perm | 8, 1)),
            Err(EINVAL),
            &what("a right too many"),
        );
        expect(with((64, perm, 1)), Err(EINVAL), &what("no known tag"));
        expect(with((tag, perm, NO_ID)), nobody, &what("the id -1"));
    }
    let old = [&1u32.to_le_bytes()[..], &whole[4..]].concat();
    let cases: [(&str, &[u8], _); 6] = [
        ("half a version", &whole[..2], Err(EINVAL)),
        ("another version", &old, Err(EOPNOTSUPP)),
        ("half an entry", &whole[..16], Err(EINVAL)),
        ("a list of any kind", &whole, Ok(0)),
        ("no entries", &whole[..4], Ok(0)),
        ("nothing", b"", Ok(0)),
    ];
    for (what, value, want) in cases {
        expect(set(&path, ACCESS, value), want, what);
    }
    expect(
        get(&path, ACCESS),
        Err(ENODATA),
        "the list after no entries",
    );

    // A new list takes the place of an old one whatever the flags say.
    let (name_at, path_at) = (text(ACCESS), text(&path));
    let set_with = |flags: u64| {
        let (value, len) = (whole.as_ptr() as u64, whole.len() as u64);
        let args = [at(&path_at), at(&name_at), value, len, flags];
        call(Sys::setxattr, args)
    };
    expect(set_with(XATTR_REPLACE), Ok(0), "to replace no list");
    expect(set_with(XATTR_CREATE), Ok(0), "to create a second one");
    expect(set_with(4), Err(EINVAL), "an unknown flag");
    let get_with = |room: &mut [u8]| {
        let (buf, len) = (room.as_mut_ptr() as u64, room.len() as u64);
        call(Sys::getxattr, [at(&path_at), at(&name_at), buf, len])
    };
    expect(get_with(&mut []), Ok(whole.len() as u64), "its length");
    expect(get_with(&mut [0; 8]), Err(ERANGE), "too little room");
}

/// Who may set a list, and on what.
fn owners_only(dir: &str) {
    let path = format!("{dir}/file");
    file(&path, 0o640);
    chmod(dir, 0o755);
    must(chown(&path, Some(USER), Some(GROUP)), "chown");
    let whole = list(0o640, &[(NAMED_USER, 6, 5)], 6);
    let backwards = value(&[(OTHER, 0, NO_ID), (USER_OBJ, 6, NO_ID)]);
    isolated(|| {
        become_user(USER + 1, GROUP, &[]);
        expect(set(&path, ACCESS, &whole), Err(EPERM), "another's list");
        expect(remove(&path, ACCESS), Err(EPERM), "to remove it");
        // What has no entries is looked at first, what is no list last.
        expect(set(&path, ACCESS, &whole[..5]), Err(EINVAL), "half a list");
        expect(set(&path, ACCESS, &backwards), Err(EPERM), "no list");
        expect(set(&path, DEFAULT, &whole), Err(EACCES), "a file's default");
        expect(get(&path, ACCESS), Err(ENODATA), "to read another's");
    });
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(set(&path, ACCESS, &backwards), Err(EINVAL), "no list");
        expect(set(&path, ACCESS, &whole), Ok(0), "the owner's list");
    });
    isolated(|| {
        become_user_with(USER + 1, GROUP, &[], cap(CAP_FOWNER));
        expect(remove(&path, ACCESS), Ok(0), "with CAP_FOWNER");
    });

    expect(set(&path, DEFAULT, &whole), Err(EACCES), "a file's default");
    expect(set(&path, DEFAULT, b""), Ok(0), "to take it away");
    expect(remove(&path, DEFAULT), Ok(0), "to remove it");
    expect(get(&path, DEFAULT), Err(ENODATA), "to read it");

    let link = format!("{dir}/link");
    must(symlink("file", &link), "a link");
    for name in [ACCESS, DEFAULT] {
        expect(set(&link, name, &whole), Err(EOPNOTSUPP), "a link's list");
        expect(get(&link, name), Err(EOPNOTSUPP), "to read it");
        expect(remove(&link, name), Err(EOPNOTSUPP), "to remove it");
    }
}

/// A list says who reads, writes, runs, searches and connects.
fn followed(dir: &str) {
    chmod(dir, 0o755);
    let path = format!("{dir}/file");
    file(&path, 0o600);
    must(chown(&path, Some(1), Some(2)), "chown");
    let named = [
        (NAMED_USER, 7, 5),
        (NAMED_USER, 0, 6),
        (NAMED_GROUP, 4, 7),
        (NAMED_GROUP, 2, 8),
        (NAMED_GROUP, 1, 9),
    ];
    let acl = value(&[
        (USER_OBJ, 2, NO_ID),
        named[0],
        named[1],
        (GROUP_OBJ, 1, NO_ID),
        named[2],
        named[3],
        named[4],
        (MASK, 6, NO_ID),
        (OTHER, 4, NO_ID),
    ]);
    must(set(&path, ACCESS, &acl), "the list");
    expect(mode(&path), 0o264, "the mode the list makes");
    // Who it is, their groups, and what they may do.
    let people: [(u32, u32, &[u32], &[u16]); 10] = [
        (1, 7, &[], &[2]),
        (5, 99, &[], &[2, 4, 6]),
        (6, 7, &[7, 8], &[]),
        (10, 2, &[], &[]),
        (10, 7, &[], &[4]),
        // What two groups give does not add up.
        (10, 7, &[7, 8], &[2, 4]),
        (10, 2, &[2, 8], &[2]),
        // The mask takes what the list gives.
        (10, 9, &[], &[]),
        (10, 99, &[], &[4]),
        (10, 99, &[9], &[]),
    ];
    for (uid, gid, groups, may) in people {
        isolated(|| {
            become_user(uid, gid, groups);
            for want in [1, 2, 4, 6] {
                let allowed = may.contains(&want);
                let what = format!("user {uid} of {gid} and {groups:?} with {want}");
                let refused = (!allowed).then_some(EACCES);
                expect(access(&path, want).err(), refused, &what);
                if want != 1 {
                    expect(open(&path, want), refused, &what);
                }
            }
        });
    }
    for (capability, reads, writes) in [
        (CAP_DAC_READ_SEARCH, None, Some(EACCES)),
        (CAP_DAC_OVERRIDE, None, None),
    ] {
        isolated(|| {
            become_user_with(6, 99, &[], cap(capability));
            expect(open(&path, 4), reads, "to read it with a capability");
            expect(open(&path, 2), writes, "to write it with a capability");
        });
    }

    // With nothing in the mask nobody looks at the list.
    must(set(&path, ACCESS, &list(0o604, &named, 0)), "a list");
    for (uid, gid, want) in [(5, 99, None), (6, 99, None), (10, 2, Some(EACCES))] {
        isolated(|| {
            become_user(uid, gid, &[]);
            expect(open(&path, 4), want, "to read it with an empty mask");
        });
    }

    let as_user = |uid: u32, test: &dyn Fn()| {
        isolated(|| {
            become_user(uid, 99, &[]);
            test();
        });
    };
    let sub = format!("{dir}/sub");
    let inner = format!("{sub}/inner");
    must(fs::create_dir(&sub), &sub);
    file(&inner, 0o666);
    for (perm, lists, searches, changes) in [
        (4, None, Some(EACCES), Some(EACCES)),
        (1, Some(EACCES), None, Some(EACCES)),
        (3, Some(EACCES), None, None),
        (7, None, None, None),
    ] {
        must(
            set(&sub, ACCESS, &list(0o700, &[(NAMED_USER, perm, 5)], 7)),
            &sub,
        );
        as_user(5, &|| {
            let what = format!("with {perm} of a directory to");
            expect(error(fs::read_dir(&sub)), lists, &format!("{what} list it"));
            let searched = error(std::env::set_current_dir(&sub));
            expect(searched, searches, &format!("{what} enter it"));
            expect(open(&inner, 4), searches, &format!("{what} reach a file"));
            let made = error(File::create(format!("{sub}/new{perm}")));
            expect(made, changes, &format!("{what} make a file"));
        });
        as_user(6, &|| {
            expect(
                error(fs::read_dir(&sub)),
                Some(EACCES),
                "another's directory",
            );
        });
    }

    let program = format!("{dir}/program");
    install(&program, 0, 0, 0o700);
    let runs = |uid| run(&program, || become_user(uid, 99, &[])).map(drop);
    expect(runs(5), Err(EACCES), "a program without a list");
    must(
        set(&program, ACCESS, &list(0o700, &[(NAMED_USER, 5, 5)], 5)),
        &program,
    );
    expect(runs(5), Ok(()), "a program the list lets them run");
    expect(runs(6), Err(EACCES), "for another");

    let socket = format!("{dir}/socket");
    let _listener = must(UnixListener::bind(&socket), "bind");
    chmod(&socket, 0o700);
    let connects = || error(UnixStream::connect(&socket));
    as_user(5, &|| {
        expect(connects(), Some(EACCES), "a socket without a list")
    });
    must(
        set(&socket, ACCESS, &list(0o700, &[(NAMED_USER, 2, 5)], 7)),
        &socket,
    );
    as_user(5, &|| expect(connects(), None, "a socket with a list"));
    as_user(6, &|| expect(connects(), Some(EACCES), "for another"));
}

/// The list and the mode follow each other.
fn in_step(dir: &str) {
    let path = format!("{dir}/file");
    file(&path, 0o600);
    let ctime = || {
        let meta = must(fs::metadata(&path), &path);
        (meta.ctime(), meta.ctime_nsec())
    };
    // Longer than a tick of the clock that stamps files.
    let pause = || std::thread::sleep(Duration::from_millis(20));
    let before = ctime();
    pause();
    expect(set(&path, ACCESS, &minimal(0o751)), Ok(0), "a minimal list");
    expect(mode(&path), 0o751, "the mode it makes");
    expect(get(&path, ACCESS), Err(ENODATA), "it is no list");
    expect(ctime() > before, true, "a new ctime with a new mode");

    let named = [(NAMED_USER, 7, 5)];
    let before = ctime();
    pause();
    must(set(&path, ACCESS, &list(0o640, &named, 6)), "a list");
    expect(mode(&path), 0o660, "the mask in the mode");
    expect(ctime() > before, true, "a new ctime with a list");
    chmod(&path, 0o4751);
    expect(mode(&path), 0o4751, "the mode of chmod");
    let changed = list(0o741, &named, 5);
    expect(get(&path, ACCESS), Ok(changed), "the list after chmod");
    let before = ctime();
    pause();
    must(remove(&path, ACCESS), "to remove the list");
    expect(mode(&path), 0o4751, "the mode keeps the mask");
    expect(ctime() > before, true, "a new ctime without the list");

    // A mask without names is more than a mode.
    let masked = value(&[
        (USER_OBJ, 7, NO_ID),
        (GROUP_OBJ, 7, NO_ID),
        (MASK, 4, NO_ID),
        (OTHER, 0, NO_ID),
    ]);
    must(set(&path, ACCESS, &masked), "a mask");
    expect(get(&path, ACCESS), Ok(masked), "a list with a mask alone");
    expect(mode(&path), 0o4740, "its mode");

    // Writing takes the set-user-ID bit, and the list stays.
    must(chown(&path, Some(0), Some(0)), "chown");
    must(set(&path, ACCESS, &list(0o640, &named, 6)), "a list");
    chmod(&path, 0o4766);
    isolated(|| {
        become_user(6, 6, &[]);
        must(fs::write(&path, "more"), "another's write");
    });
    expect(mode(&path), 0o766, "the mode after a write");
    expect(
        get(&path, ACCESS),
        Ok(list(0o746, &named, 6)),
        "the list after it",
    );
}

/// A list takes the set-group-ID bit from an owner outside the group.
fn set_group_id(dir: &str) {
    let path = format!("{dir}/file");
    file(&path, 0o640);
    must(chown(&path, Some(USER), Some(50)), "chown");
    let acl = list(0o770, &[(NAMED_USER, 7, 5)], 7);
    let cases: [(&[u32], u64, u32); 3] = [
        (&[], 0, 0),
        (&[50], 0, 0o2000),
        (&[], cap(CAP_FSETID), 0o2000),
    ];
    for (groups, kept, bit) in cases {
        chmod(&path, 0o2770);
        isolated(|| {
            become_user_with(USER, GROUP, groups, kept);
            must(set(&path, ACCESS, &acl), "the list");
        });
        expect(mode(&path), bit | 0o770, "the mode after the list");
    }
}

/// What is made in a directory with a default list has that in place of the
/// umask.
fn inherited(dir: &str) {
    umask(0o077);
    let sub = format!("{dir}/sub");
    must(fs::create_dir(&sub), &sub);
    let named = [(NAMED_USER, 7, 5), (NAMED_GROUP, 6, 6)];
    let default = list(0o754, &named, 7);
    must(set(&sub, DEFAULT, &default), "a default list");
    expect(get(&sub, DEFAULT).as_ref(), Ok(&default), "that list");
    expect(get(&sub, ACCESS), Err(ENODATA), "the directory's own");
    expect(mode(&sub), 0o700, "the mode of the directory");
    expect(names(&sub).contains(&DEFAULT.into()), true, "its name");

    let in_sub = |name: &str| format!("{sub}/{name}");
    let path = in_sub("file");
    const O_CREAT: u64 = 0o100;
    let made = text(&path);
    must(call(Sys::openat, [CWD, at(&made), O_CREAT, 0o646]), "open");
    expect(mode(&path), 0o644, "the mode of a new file");
    let want = list(0o654, &named, 4);
    expect(get(&path, ACCESS), Ok(want), "its list");
    expect(get(&path, DEFAULT), Err(ENODATA), "its default list");
    isolated(|| {
        become_user(5, 99, &[]);
        expect(open(&path, 4), Some(EACCES), "to get there");
    });

    let path = in_sub("dir");
    let made = text(&path);
    must(call(Sys::mkdirat, [CWD, at(&made), 0o1777]), "mkdir");
    expect(mode(&path), 0o1774, "the mode of a new directory");
    expect(get(&path, ACCESS).as_ref(), Ok(&default), "its list");
    expect(
        get(&path, DEFAULT).as_ref(),
        Ok(&default),
        "its default list",
    );

    const S_IFIFO: u64 = 0o010000;
    let path = in_sub("fifo");
    let made = text(&path);
    must(
        call(Sys::mknodat, [CWD, at(&made), S_IFIFO | 0o666, 0]),
        "mknod",
    );
    expect(mode(&path), 0o664, "the mode of a FIFO");

    // The file of a socket does not get around the umask.
    let path = in_sub("socket");
    drop(must(UnixListener::bind(&path), "bind"));
    expect(mode(&path), 0o700, "the mode of a socket");
    let want = list(0o750, &named, 0);
    expect(get(&path, ACCESS), Ok(want), "its list");

    let path = in_sub("link");
    must(symlink("file", &path), "symlink");
    expect(mode(&path), 0o777, "the mode of a link");

    let directory = if cfg!(target_arch = "aarch64") {
        0o40000
    } else {
        0o200000
    };
    const O_TMPFILE: u64 = 0o20000000;
    let dir_at = text(&sub);
    let flags = O_TMPFILE | directory | 2;
    let fd = must(
        call(Sys::openat, [CWD, at(&dir_at), flags, 0o660]),
        "O_TMPFILE",
    );
    let unnamed = format!("/proc/self/fd/{fd}");
    let mut value = [0u8; 256];
    let (path, name) = (text(&unnamed), text(ACCESS));
    let args = [at(&path), at(&name), value.as_mut_ptr() as u64, 256];
    let len = must(call(Sys::getxattr, args), "the list of O_TMPFILE");
    let want = list(0o650, &named, 6);
    expect(&value[..len as usize], &want[..], "its value");

    // One without names takes the place of the umask too.
    must(
        set(&sub, DEFAULT, &minimal(0o644)),
        "a minimal default list",
    );
    let path = in_sub("plain");
    must(File::create(&path), &path);
    expect(mode(&path), 0o644, "the mode a minimal default list makes");
    expect(get(&path, ACCESS), Err(ENODATA), "no list for it");
    must(remove(&sub, DEFAULT), "to remove the default list");
    let path = in_sub("masked");
    must(File::create(&path), &path);
    expect(mode(&path), 0o600, "the mode the umask makes");

    // Files that come from elsewhere keep what they have.
    must(set(&sub, DEFAULT, &default), "a default list");
    let (from, to) = (format!("{dir}/elsewhere"), in_sub("moved"));
    file(&from, 0o640);
    must(fs::rename(&from, &to), "rename");
    expect(mode(&to), 0o640, "the mode of a file that moved");
    expect(get(&to, ACCESS), Err(ENODATA), "its list");
}

/// In a user namespace a list has its ids.
fn of_a_namespace(dir: &str) {
    let path = format!("{dir}/file");
    file(&path, 0o600);
    must(chown(&path, Some(10_000), Some(10_000)), "chown");
    let named = |user, group| {
        let named = [(NAMED_USER, 4, user), (NAMED_GROUP, 4, group)];
        list(0o600, &named, 4)
    };
    // Its ids from 0 to 999 are those from 10000 on outside.
    let namespace = owners();
    let enter = || {
        let args = [namespace.as_raw_fd() as u64, CLONE_NEWUSER];
        must(call(Sys::setns, args), "setns");
    };
    isolated(|| {
        enter();
        must(set(&path, ACCESS, &named(5, 6)), "a list inside");
        expect(get(&path, ACCESS), Ok(named(5, 6)), "the list inside");
        let none = set(&path, ACCESS, &named(1000, 6));
        expect(none, Err(EINVAL), "a user with no name outside");
    });
    let outside = named(10_005, 10_006);
    expect(get(&path, ACCESS), Ok(outside), "the list outside");
    must(set(&path, ACCESS, &named(5, 10_006)), "a list outside");
    isolated(|| {
        enter();
        let shown = get(&path, ACCESS);
        expect(shown, Ok(named(NO_ID, 6)), "who has no name inside");
    });
}

/// Through a mount with other owners a list is about those.
fn of_a_mount(dir: &str) {
    let (files, mnt) = (format!("{dir}/files"), format!("{dir}/mnt"));
    for name in [dir, &files, &mnt] {
        must(fs::create_dir_all(name), name);
        chmod(name, 0o755);
    }
    let (below, above) = (format!("{files}/file"), format!("{mnt}/file"));
    file(&below, 0o600);
    let named = |user, group| {
        let named = [(NAMED_USER, 4, user), (NAMED_GROUP, 4, group)];
        list(0o600, &named, 4)
    };
    must(set(&below, ACCESS, &named(5, 5000)), "a list");
    mount_with(&files, &mnt, &owners());
    expect(
        get(&above, ACCESS),
        Ok(named(10_005, NO_ID)),
        "the list shown",
    );
    let reads = |path: &str, uid: u32| {
        isolated(|| {
            become_user(uid, 99, &[]);
            expect(open(path, 4), None, &format!("user {uid} at {path}"));
        });
    };
    reads(&below, 5);
    reads(&above, 10_005);
    isolated(|| {
        become_user(5, 99, &[]);
        expect(open(&above, 4), Some(EACCES), "who it is below");
    });
    must(set(&above, ACCESS, &named(10_007, 10_008)), "a list");
    expect(get(&below, ACCESS), Ok(named(7, 8)), "what is kept of it");
    let outside = set(&above, ACCESS, &named(7, 10_008));
    expect(outside, Err(EINVAL), "a user the mount has no name for");

    // A default list goes to new files as it is kept.
    must(set(&mnt, DEFAULT, &named(10_007, 10_008)), "a default list");
    isolated(|| {
        become_user(10_000, 10_000, &[]);
        must(File::create(format!("{mnt}/new")), "a new file");
    });
    let new = get(&format!("{files}/new"), ACCESS);
    expect(new, Ok(named(7, 8)), "the list of a new file");
}

/// The calls that take a directory and a path, and those that take a
/// descriptor.
fn other_calls(dir: &str) {
    let path = format!("{dir}/file");
    file(&path, 0o600);
    let link = format!("{dir}/link");
    must(symlink("file", &link), "a link");
    let acl = list(0o600, &[(NAMED_USER, 4, 5)], 4);
    let dirfd = must(File::open(dir), dir);
    let open_file = must(File::open(&path), &path);
    let (dirfd, fd) = (dirfd.as_raw_fd() as u64, open_file.as_raw_fd() as u64);
    let name = text(ACCESS);
    let args = |value: u64, len: usize, flags: u32| [value, len as u64 | u64::from(flags) << 32];
    let setting = args(acl.as_ptr() as u64, acl.len(), 0);
    let set_at = |fd: u64, path: &str, flags: u64, args: &[u64], size: u64| {
        let path = text(path);
        let args = args.as_ptr() as u64;
        call(
            Sys::setxattrat,
            [fd, at(&path), flags, at(&name), args, size],
        )
    };
    let get_at = |fd: u64, path: &str, flags: u64, more: u32| {
        let path = text(path);
        let mut room = [0u8; 256];
        let args = args(room.as_mut_ptr() as u64, room.len(), more);
        let args = [fd, at(&path), flags, at(&name), args.as_ptr() as u64, 16];
        let len = call(Sys::getxattrat, args)?;
        Ok(room[..len as usize].to_vec())
    };
    let remove_at = |fd: u64, path: &str, flags: u64| {
        let path = text(path);
        call(Sys::removexattrat, [fd, at(&path), flags, at(&name)])
    };
    expect(set_at(dirfd, "file", 0, &setting, 16), Ok(0), "setxattrat");
    expect(get_at(dirfd, "file", 0, 0).as_ref(), Ok(&acl), "getxattrat");
    expect(
        get_at(dirfd, "link", 0, 0).as_ref(),
        Ok(&acl),
        "through a link",
    );
    let nofollow = get_at(dirfd, "link", AT_SYMLINK_NOFOLLOW, 0);
    expect(nofollow, Err(EOPNOTSUPP), "of a link");
    let by_fd = get_at(fd, "", AT_EMPTY_PATH, 0);
    expect(by_fd.as_ref(), Ok(&acl), "of a descriptor");
    expect(get_at(fd, "", 0, 0), Err(ENOENT), "without a path");
    expect(get_at(dirfd, "file", 1, 0), Err(EINVAL), "an unknown flag");
    expect(
        get_at(dirfd, "file", 0, 1),
        Err(EINVAL),
        "flags to read with",
    );
    let longer = [setting[0], setting[1], 0];
    expect(
        set_at(dirfd, "file", 0, &longer, 24),
        Ok(0),
        "more arguments",
    );
    let unknown = [setting[0], setting[1], 1];
    expect(
        set_at(dirfd, "file", 0, &unknown, 24),
        Err(E2BIG),
        "unknown ones",
    );
    expect(
        set_at(dirfd, "file", 0, &setting, 8),
        Err(EINVAL),
        "too few",
    );
    let mut names = [0u8; 256];
    let empty = text("");
    let room = [names.as_mut_ptr() as u64, names.len() as u64];
    let args = [fd, at(&empty), AT_EMPTY_PATH, room[0], room[1]];
    let len = must(call(Sys::listxattrat, args), "listxattrat") as usize;
    let listed = names[..len].split(|&byte| byte == 0);
    expect(
        listed.clone().any(|one| one == ACCESS.as_bytes()),
        true,
        "the names",
    );
    expect(remove_at(dirfd, "file", 0), Ok(0), "removexattrat");
    expect(
        get_at(dirfd, "file", 0, 0),
        Err(ENODATA),
        "a list that went",
    );

    let (value, len) = (acl.as_ptr() as u64, acl.len() as u64);
    expect(
        call(Sys::fsetxattr, [fd, at(&name), value, len, 0]),
        Ok(0),
        "fsetxattr",
    );
    let mut room = vec![0u8; 256];
    let args = [fd, at(&name), room.as_mut_ptr() as u64, 256];
    let len = must(call(Sys::fgetxattr, args), "fgetxattr");
    expect(&room[..len as usize], &acl[..], "its value");
    expect(
        call(Sys::fremovexattr, [fd, at(&name)]),
        Ok(0),
        "fremovexattr",
    );
}

/// Checks the lists of files in a new directory of `base`. The program calls
/// this first, as one of the checks runs it.
pub fn check(base: &str) {
    crate::identity::report_if_asked();
    let dir = format!("{base}/access_lists");
    if let Err(err) = fs::remove_dir_all(&dir) {
        expect(err.kind(), ErrorKind::NotFound, "what an earlier run left");
    }
    umask(0o022);
    type Check = fn(&str);
    let checks: [(&str, Check); 9] = [
        ("values", values),
        ("owners_only", owners_only),
        ("followed", followed),
        ("in_step", in_step),
        ("set_group_id", set_group_id),
        ("inherited", inherited),
        ("of_a_namespace", of_a_namespace),
        ("of_a_mount", of_a_mount),
        ("other_calls", other_calls),
    ];
    for (name, check) in checks {
        println!("{name}");
        let dir = format!("{dir}/{name}");
        must(fs::create_dir_all(&dir), &dir);
        inside(0, || check(&dir));
    }
    must(fs::remove_dir_all(&dir), "removing the files");
}
