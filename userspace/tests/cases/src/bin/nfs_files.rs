//! A directory of an NFS server, mounted read-only: names, attributes, contents
//! and what a user may do are those that the server has, also once they change
//! there. The server is Linux on a machine beside.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::namespaces::{must, umount, MS_RDONLY};
use cases::nfs_beside::{
    error, mount, numbers, serve, serves, try_mount, Beside, AT, BELOW, SERVER,
};
use cases::nfs_use::{as_user, drop_caches, entries, in_pieces, same, soon, ACTIMEO};
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;
use cases::uring::{Op, Ring, Sqe};

const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const EINVAL: i32 = 22;
const EROFS: i32 = 30;
const ECONNREFUSED: i32 = 111;
/// `NFS_SUPER_MAGIC`.
const MAGIC: i64 = 0x6969;
/// Longer than one reply about a directory has room for.
const MANY: usize = 3000;
/// The lines of the file `big`, which takes several requests to read.
const LINES: usize = 1_000_000;

pub fn main() {
    if serves() {
        return serve();
    }
    let mut beside = Beside::find();
    beside.order(
        "mkdir -p d/deep/er empty many; echo hello > d/a; chmod 640 d/a; chown 1000:100 d/a
         touch -d @1000000000 d/a; ln -s a d/link; mkfifo d/pipe; mknod d/null c 1 3
         ln d/a d/again; chmod 1777 empty; i=0
         cp /bin/busybox .; dd if=/dev/zero of=holes bs=1 count=1 seek=300000
         while [ $i -lt 3000 ]; do echo many/a_file_with_a_long_name_$i; i=$((i+1)); done | xargs touch",
    );
    beside.order(&format!("numbers {LINES} big"));
    let big = &numbers(LINES);
    must(fs::create_dir_all(AT), AT);
    refused();
    let version = |minor| format!("vers=4.{minor},{ACTIMEO}");
    for minor in [2, 1] {
        mount("/", &version(minor));
        shown(minor);
        names(&mut beside);
        another_filesystem(&mut beside);
        listed(&mut beside);
        rights();
        contents(&mut beside, big);
        read_only();
        if minor == 2 {
            by_ring(big);
            news(&mut beside);
            restarted(&mut beside, big);
        }
        must(umount(AT, 0), "umount");
    }
    mount("/", "vers=4.2");
    replaced(&mut beside);
    must(umount(AT, 0), "umount");
    mount("/d/deep", &version(2));
    assert_eq!(entries(Path::new(AT)), ["er"]);
    must(umount(AT, 0), "umount of a directory below");
    mount(&format!("/{BELOW}"), &version(2));
    assert_eq!(entries(Path::new(AT)), ["file"]);
    must(umount(AT, 0), "umount of another filesystem");
    let known = must(fs::read_to_string("/proc/filesystems"), "filesystems");
    for kind in ["nodev\tnfs", "nodev\tnfs4"] {
        assert!(known.lines().any(|line| line == kind), "no {kind}");
    }
}

fn refused() {
    let tried = |path: &str, options: &str| try_mount(path, options, MS_RDONLY);
    assert_eq!(tried("/nowhere", "vers=4.2"), Err(ENOENT));
    assert!(tried("/d/a/b", "vers=4.2").is_err());
    assert_eq!(tried("/", "vers=4.2,no_such_option"), Err(EINVAL));
    // Nobody is there, and nobody waits for one to come.
    assert_eq!(tried("/", "vers=4.2,port=2050"), Err(ECONNREFUSED));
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
    for option in [
        "ro",
        &version,
        &address,
        "hard",
        "sec=sys",
        "proto=tcp",
        "local_lock=none",
    ] {
        assert!(options.contains(option), "{option} is not in {line}");
    }
    let mut room = [0i64; 15];
    let path = format!("{AT}/d\0");
    let args = [path.as_ptr() as u64, room.as_mut_ptr() as u64];
    must(call(Sys::statfs, args), "statfs");
    assert_eq!(room[0], MAGIC);
    assert!(room[2] >= room[3] && room[3] > 0, "{room:?}");
}

fn names(beside: &mut Beside) {
    let at = |name: &str| format!("{AT}/{name}");
    let look = |name: &str| must(fs::symlink_metadata(at(name)), name);
    let file = look("d/a");
    assert!(file.is_file());
    assert_eq!((file.mode() & 0o7777, file.len()), (0o640, 6));
    assert_eq!((file.uid(), file.gid(), file.nlink()), (1000, 100, 2));
    assert_eq!((file.mtime(), file.mtime_nsec()), (1_000_000_000, 0));
    // Not every client tells it. The time that was set is another one.
    if let Ok(birth) = file.created() {
        assert!(birth > must(file.modified(), "mtime"));
    }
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

/// Files of two filesystems of the server may have the same number, so they are
/// on two devices.
fn another_filesystem(beside: &mut Beside) {
    beside.order(&format!("echo below > {BELOW}/file"));
    let look = |name: &str| {
        let path = format!("{AT}/{name}");
        must(fs::symlink_metadata(path), name)
    };
    // Linux mounts it once somebody goes there.
    let file = format!("{BELOW}/file");
    let inside = look(&file);
    let (root, below) = (look(""), look(BELOW));
    assert!(below.is_dir());
    assert_ne!(root.dev(), below.dev());
    assert_eq!(root.dev(), look("d/a").dev());
    assert_eq!(below.dev(), inside.dev());
    let opened = must(File::open(format!("{AT}/{file}")), &file);
    assert_eq!(must(opened.metadata(), "fstat").dev(), below.dev());
    assert_eq!(in_pieces(&opened, 100), b"below\n");
    assert_eq!(look(&format!("{BELOW}/..")).ino(), root.ino());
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
    // Each piece holds less than a hundred names, and each reply many hundred.
    drop_caches();
    let before = asked_for_names(beside);
    let mut pieces = in_small_pieces("many");
    pieces.sort();
    there.extend([".", ".."]);
    there.sort();
    assert_eq!(pieces, there);
    let asked = asked_for_names(beside) - before;
    assert!(
        (1..=20).contains(&asked),
        "{asked} requests for {MANY} names"
    );
}

/// How often the server was asked for the names in a directory.
fn asked_for_names(beside: &mut Beside) -> u64 {
    const READDIR: usize = 26;
    let counts = beside.order("grep proc4ops /proc/net/rpc/nfsd");
    // Two words, and a count for each operation.
    let count = counts.split_whitespace().nth(2 + READDIR);
    let count = count.and_then(|count| count.parse().ok());
    count.unwrap_or_else(|| fail(format!("no count of READDIR: {counts}")))
}

/// The names in a directory, `.` and `..` too, from calls with room for a few
/// each.
fn in_small_pieces(name: &str) -> Vec<String> {
    // Of an entry: two numbers of 8 bytes, its length of 2, its kind of 1.
    const NAME: usize = 19;
    let dir = must(File::open(format!("{AT}/{name}")), name);
    let (mut room, mut names) = ([0u8; 2048], Vec::new());
    loop {
        let args = [
            dir.as_raw_fd() as u64,
            room.as_mut_ptr() as u64,
            room.len() as u64,
        ];
        let mut rest = &room[..must(call(Sys::getdents64, args), "getdents64") as usize];
        if rest.is_empty() {
            return names;
        }
        while !rest.is_empty() {
            let len = usize::from(u16::from_ne_bytes([rest[16], rest[17]]));
            let (entry, more) = rest.split_at(len);
            let name = entry[NAME..].split(|&byte| byte == 0).next();
            names.push(String::from_utf8_lossy(name.unwrap_or_default()).into_owned());
            rest = more;
        }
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

/// What names led to may be remembered for a minute. A file that took the place
/// of another one is found by its name at once all the same, as the server says
/// at each opening what it opens.
fn replaced(beside: &mut Beside) {
    let at = |name: &str| format!("{AT}/swap/{name}");
    let read = |name: &str| String::from_utf8(must(fs::read(at(name)), name)).unwrap();
    beside.order(
        "mkdir -p swap/dir; cd swap; for name in gone kept seen; do echo old > $name; done
         ln kept linked; echo old > dir/file",
    );
    for name in ["gone", "kept", "linked", "seen", "dir/file"] {
        assert_eq!(read(name), "old\n", "{name}");
    }
    let old = must(fs::metadata(at("seen")), "seen").ino();
    beside.order(
        "cd swap; for name in gone kept seen; do echo new one > new; mv new $name; done
         rm -r dir; mkdir dir; echo new one > dir/file",
    );
    assert_eq!(
        read("gone"),
        "new one\n",
        "in the place of a file that is gone"
    );
    // Linux opens the file that it remembers, which is still there.
    if is_epitaph() {
        let kept = read("kept");
        assert_eq!(kept, "new one\n", "in the place of a file with two names");
    }
    assert_eq!(read("linked"), "old\n");
    assert_eq!(read("dir/file"), "new one\n", "in the place of a directory");
    // The attributes of the old one hold for three seconds. Then the server says
    // that it is gone, and nobody hears of that.
    soon("another file for stat", || {
        must(fs::metadata(at("seen")), "seen").ino() != old
    });
    beside.order("rm -r swap");
}

fn contents(beside: &mut Beside, big: &[u8]) {
    const O_DIRECT: i32 = if cfg!(target_arch = "x86_64") {
        0o40000
    } else {
        0o200000
    };
    let at = |name: &str| format!("{AT}/{name}");
    let read = |name: &str| must(fs::read(at(name)), name);
    assert_eq!(read("d/a"), b"hello\n");
    assert_eq!(read("d/link"), b"hello\n");
    same("all at once", &read("big"), big);
    let file = must(File::open(at("big")), "big");
    assert_eq!(beside.order("opened"), "big 1\n");
    same("from memory", &in_pieces(&file, 70_001), big);
    drop_caches();
    same("in pieces", &in_pieces(&file, 70_001), big);
    drop_caches();
    // Backwards, so that nobody reads ahead.
    let mut piece = [0; 100];
    for start in (0..big.len() - 100).rev().step_by(77_773) {
        must(file.read_exact_at(&mut piece, start as u64), "backwards");
        same("backwards", &piece, &big[start..][..100]);
    }
    let end = big.len() as u64;
    assert_eq!(must(file.read_at(&mut piece, end - 5), "the end"), 5);
    assert_eq!(must(file.read_at(&mut piece, end), "past the end"), 0);
    let direct = File::options()
        .read(true)
        .custom_flags(O_DIRECT)
        .open(at("big"));
    same(
        "past the cache",
        &in_pieces(&must(direct, "O_DIRECT"), 1 << 20),
        big,
    );
    drop_caches();
    same("mapped", Mapped::new(&file, big.len()).bytes(), big);
    drop(file);
    let mut holes = vec![0; 300_000];
    holes.push(0);
    same("a hole", &read("holes"), &holes);
    soon("the end of all openings", || {
        beside.order("opened").is_empty()
    });

    drop_caches();
    thread::scope(|scope| {
        for part in 0..8 {
            scope.spawn(move || {
                let file = must(File::open(format!("{AT}/big")), "big");
                let mut own = vec![0; big.len() / 8];
                let start = part * own.len();
                must(file.read_exact_at(&mut own, start as u64), "a part");
                same("by many", &own, &big[start..][..own.len()]);
            });
        }
    });
    drop_caches();
    let run = Command::new(at("busybox")).args(["echo", "runs"]).output();
    assert_eq!(must(run, "a program of the server").stdout, b"runs\n");

    // Whoever opens a file finds what was in it when others closed it.
    beside.order("echo first > turn");
    assert_eq!(read("turn"), b"first\n");
    for turn in 0..20 {
        beside.order(&format!("echo turn {turn:02} > turn"));
        assert_eq!(read("turn"), format!("turn {turn:02}\n").as_bytes());
    }
    beside.order("rm turn");
}

/// A file that is mapped to be read.
struct Mapped {
    start: *const u8,
    len: usize,
}

impl Mapped {
    fn new(file: &File, len: usize) -> Mapped {
        const PROT_READ: u64 = 1;
        const MAP_PRIVATE: u64 = 2;
        let args = [
            0,
            len as u64,
            PROT_READ,
            MAP_PRIVATE,
            file.as_raw_fd() as u64,
            0,
        ];
        let start = must(call(Sys::mmap, args), "mmap") as *const u8;
        Mapped { start, len }
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the kernel mapped so many bytes there, and nobody changes the
        // file meanwhile.
        unsafe { std::slice::from_raw_parts(self.start, self.len) }
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        let _ = call(Sys::munmap, [self.start as u64, self.len as u64]);
    }
}

/// A file that is open goes on after the server went away and came back.
fn restarted(beside: &mut Beside, big: &[u8]) {
    let file = must(File::open(format!("{AT}/big")), "big");
    let mut half = vec![0; big.len() / 2];
    must(file.read_exact_at(&mut half, 0), "the first half");
    drop_caches();
    beside.order("stop");
    let reader = thread::spawn(move || in_pieces(&file, 1 << 16));
    thread::sleep(Duration::from_millis(300));
    assert!(!reader.is_finished(), "read without a server");
    beside.order("start");
    let all = reader.join().unwrap_or_else(|_| fail("the reader failed"));
    same("after a restart", &all, big);
}

/// Reads by `io_uring` what is in memory, once right away and once after the
/// server has to be asked again whether the file is as old as that.
fn by_ring(big: &[u8]) {
    let path = format!("{AT}/big");
    let file = must(File::open(&path), &path);
    let ring = Ring::new(4);
    for wait in [0, 0, 1500] {
        thread::sleep(Duration::from_millis(wait));
        let mut is = [0; 6000];
        let read = Sqe::new(Op::READ, 1).on(&file).into(&mut is);
        assert_eq!(ring.run(read), 6000, "a read after {wait} ms");
        same("what a ring read", &is, &big[..6000]);
    }
}

fn read_only() {
    let at = |name: &str| format!("{AT}/{name}");
    assert_eq!(error(File::create(at("d/made"))), EROFS);
    assert_eq!(error(fs::create_dir(at("d/made"))), EROFS);
    assert_eq!(error(fs::remove_file(at("d/a"))), EROFS);
    assert_eq!(error(fs::rename(at("d/a"), at("d/b"))), EROFS);
}
