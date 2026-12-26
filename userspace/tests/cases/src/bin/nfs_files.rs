//! A directory of an NFS server, mounted read-only: names, attributes and what
//! a user may do are those that the server has, also once they change there. The
//! server is Linux on a machine beside.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::namespaces::{must, umount, MS_RDONLY};
use cases::nfs_beside::{serve, serves, Beside, CLIENT, SERVER};
use cases::raw::{call, Sys};
use cases::sys;

const AT: &str = "/tmp/nfs_files";
const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const EINVAL: i32 = 22;
const EROFS: i32 = 30;
/// `NFS_SUPER_MAGIC`.
const MAGIC: i64 = 0x6969;
/// Longer than one reply about a directory has room for.
const MANY: usize = 3000;
/// How long the attributes of a file and of a directory hold at most in these
/// mounts, and how long a test waits for new ones.
const ACTIMEO: &str = "actimeo=1";
const SOON: Duration = Duration::from_secs(4);

fn main() {
    if serves() {
        return serve();
    }
    let mut beside = Beside::find();
    beside.order(
        "mkdir -p d/deep/er empty many; echo hello > d/a; chmod 640 d/a; chown 1000:100 d/a
         touch -d @1000000000 d/a; ln -s a d/link; mkfifo d/pipe; mknod d/null c 1 3
         ln d/a d/again; chmod 1777 empty; i=0
         while [ $i -lt 3000 ]; do echo many/a_file_with_a_long_name_$i; i=$((i+1)); done | xargs touch",
    );
    must(fs::create_dir_all(AT), AT);
    refused();
    let version = |minor| format!("vers=4.{minor},{ACTIMEO}");
    for minor in [2, 1] {
        mount("/", &version(minor));
        shown(minor);
        names(&mut beside);
        listed(&mut beside);
        rights();
        news(&mut beside);
        read_only();
        must(umount(AT, 0), "umount");
    }
    mount("/d/deep", &version(2));
    assert_eq!(entries(Path::new(AT)), ["er"]);
    must(umount(AT, 0), "umount of a directory below");
    beside.order("rm -rf d empty many");
}

fn try_mount(path: &str, options: &str, flags: u64) -> Result<u64, i32> {
    let text = |text: &str| format!("{text}\0");
    let (source, at, kind) = (text(&format!("{SERVER}:{path}")), text(AT), text("nfs4"));
    let options = text(&format!("{options},addr={SERVER},clientaddr={CLIENT}"));
    let place = |text: &String| text.as_ptr() as u64;
    let args = [
        place(&source),
        place(&at),
        place(&kind),
        flags,
        place(&options),
    ];
    call(Sys::mount, args)
}

fn mount(path: &str, options: &str) {
    if let Err(err) = try_mount(path, options, MS_RDONLY) {
        fail(format!("mount of {path} with {options}: {err}"));
    }
}

fn refused() {
    let tried = |path: &str, options: &str| try_mount(path, options, MS_RDONLY);
    assert_eq!(tried("/nowhere", "vers=4.2"), Err(ENOENT));
    assert!(tried("/d/a/b", "vers=4.2").is_err());
    assert_eq!(tried("/", "vers=4.2,no_such_option"), Err(EINVAL));
}

fn shown(minor: u32) {
    let mounts = must(fs::read_to_string("/proc/mounts"), "/proc/mounts");
    let line = mounts.lines().find(|line| line.contains(AT));
    let line = line.unwrap_or_else(|| fail("the mount is not shown"));
    let words: Vec<&str> = line.split(' ').collect();
    assert_eq!(words[..3], [&format!("{SERVER}:/"), AT, "nfs4"]);
    let options: BTreeSet<&str> = words[3].split(',').collect();
    let version = format!("vers=4.{minor}");
    let address = format!("addr={SERVER}");
    for option in ["ro", &version, &address, "hard", "sec=sys", "proto=tcp"] {
        assert!(options.contains(option), "{option} is not in {line}");
    }
    let mut room = [0i64; 15];
    let path = format!("{AT}/d\0");
    let args = [path.as_ptr() as u64, room.as_mut_ptr() as u64];
    must(call(Sys::statfs, args), "statfs");
    assert_eq!(room[0], MAGIC);
    assert!(room[2] >= room[3] && room[3] > 0, "{room:?}");
}

fn error<T>(result: io::Result<T>) -> i32 {
    match result {
        Ok(_) => 0,
        Err(err) => err.raw_os_error().unwrap_or(-1),
    }
}

fn names(beside: &mut Beside) {
    let at = |name: &str| format!("{AT}/{name}");
    let look = |name: &str| must(fs::symlink_metadata(at(name)), name);
    let file = look("d/a");
    assert!(file.is_file());
    assert_eq!((file.mode() & 0o7777, file.len()), (0o640, 6));
    assert_eq!((file.uid(), file.gid(), file.nlink()), (1000, 100, 2));
    assert_eq!((file.mtime(), file.mtime_nsec()), (1_000_000_000, 0));
    let number = beside.order("ls -i d/a");
    assert_eq!(
        number.split_whitespace().next(),
        Some(&*file.ino().to_string())
    );
    assert_eq!(look("d/again").ino(), file.ino());
    assert!(look("d/pipe").file_type().is_fifo());
    let device = look("d/null");
    assert!(device.file_type().is_char_device());
    assert_eq!(device.rdev(), 0x103);
    assert_eq!(look("empty").mode() & 0o7777, 0o1777);
    assert_eq!(
        must(fs::read_link(at("d/link")), "readlink"),
        Path::new("a")
    );
    assert_eq!(must(fs::metadata(at("d/link")), "d/link").ino(), file.ino());
    let up = must(fs::metadata(at("d/deep/er/../../..")), "..");
    assert_eq!(up.ino(), look("").ino());
    assert_eq!(error(fs::metadata(at("d/none"))), ENOENT);
    assert_eq!(error(fs::metadata(at("none/none"))), ENOENT);
}

fn entries(dir: &Path) -> Vec<String> {
    let entries = must(fs::read_dir(dir), "a directory");
    let name = |entry: io::Result<fs::DirEntry>| {
        let entry = must(entry, "an entry");
        entry.file_name().to_string_lossy().into_owned()
    };
    let mut names: Vec<String> = entries.map(name).collect();
    names.sort();
    names
}

fn listed(beside: &mut Beside) {
    let at = Path::new(AT);
    assert_eq!(entries(&at.join("empty")), [""; 0]);
    let names = ["a", "again", "deep", "link", "null", "pipe"];
    assert_eq!(entries(&at.join("d")), names);
    for entry in must(fs::read_dir(at.join("d")), "d").flatten() {
        let kind = must(entry.file_type(), "the type of an entry");
        let same = must(fs::symlink_metadata(entry.path()), "an entry");
        assert_eq!(kind, same.file_type(), "{:?}", entry.path());
    }
    let many = entries(&at.join("many"));
    assert_eq!(many.len(), MANY);
    let there = beside.order("ls many");
    let mut there: Vec<&str> = there.lines().collect();
    there.sort();
    assert_eq!(many, there);
}

/// Runs `check` as a user with no group beside `gid`.
fn as_user(uid: u64, gid: u64, check: impl FnOnce()) {
    let child = sys::spawn(|| {
        must(call(Sys::setgroups, [0, 0]), "setgroups");
        must(call(Sys::setresgid, [gid, gid, gid]), "setresgid");
        must(call(Sys::setresuid, [uid, uid, uid]), "setresuid");
        check();
        0
    });
    let status = sys::wait(child);
    if sys::exit_code(status) != Some(0) {
        fail(format!("as user {uid} of group {gid}: status {status:#x}"));
    }
}

/// `access` of the caller to read, write and execute.
fn may(name: &str, wanted: u64) -> Result<u64, i32> {
    const AT_FDCWD: u64 = -100i64 as u64;
    const AT_EACCESS: u64 = 0x200;
    let path = format!("{AT}/{name}\0");
    call(
        Sys::faccessat2,
        [AT_FDCWD, path.as_ptr() as u64, wanted, AT_EACCESS],
    )
}

fn rights() {
    const READ: u64 = 4;
    const WRITE: u64 = 2;
    const RUN: u64 = 1;
    as_user(1000, 100, || {
        assert_eq!(may("d/a", READ), Ok(0));
        assert_eq!(may("d/a", RUN), Err(EACCES));
        assert_eq!(may("d/a", WRITE), Err(EROFS));
    });
    as_user(2000, 100, || assert_eq!(may("d/a", READ), Ok(0)));
    as_user(2000, 200, || {
        assert_eq!(may("d/a", READ), Err(EACCES));
        assert_eq!(may("d", READ | RUN), Ok(0));
    });
}

/// Waits until `is_so`, as long as what is known may be used at most.
fn soon(what: &str, mut is_so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_so() {
        if start.elapsed() > SOON {
            fail(format!("{what} is not seen"));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// What changes at the server is seen once the attributes are asked for again.
fn news(beside: &mut Beside) {
    let at = |name: &str| format!("{AT}/{name}");
    assert_eq!(error(fs::metadata(at("empty/new"))), ENOENT);
    beside.order("echo more > empty/new");
    soon("a new file", || fs::metadata(at("empty/new")).is_ok());
    assert_eq!(entries(&Path::new(AT).join("empty")), ["new"]);
    beside.order("echo more >> empty/new; chmod 600 empty/new");
    soon("a longer file", || {
        let file = must(fs::metadata(at("empty/new")), "empty/new");
        (file.len(), file.mode() & 0o777) == (10, 0o600)
    });
    let old = must(fs::metadata(at("empty/new")), "empty/new").ino();
    beside.order("echo other > other; mv other empty/new");
    soon("another file of the same name", || {
        must(fs::metadata(at("empty/new")), "empty/new").ino() != old
    });
    beside.order("rm empty/new");
    soon("a file that is gone", || {
        error(fs::metadata(at("empty/new"))) == ENOENT
    });
}

fn read_only() {
    let at = |name: &str| format!("{AT}/{name}");
    assert_eq!(error(File::create(at("d/made"))), EROFS);
    assert_eq!(error(fs::create_dir(at("d/made"))), EROFS);
    assert_eq!(error(fs::remove_file(at("d/a"))), EROFS);
    assert_eq!(error(fs::rename(at("d/a"), at("d/b"))), EROFS);
}
