//! `FITRIM` on the root: who may call it and with what, that the blocks of
//! a removed file read as zeros on the disk afterwards, on a filesystem that
//! tells which they were, that a second trim
//! leaves alone what the first one did, and that files written meanwhile
//! keep their contents. A disk that discards nothing fails with
//! `EOPNOTSUPP`, as a USB one does.

use std::ffi::{c_int, c_ulong};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use disk::device::{self, Aligned, O_DIRECT};
use disk::is_on_cairn;
use disk::written::{must, Rng};

const FITRIM: c_ulong = 0xc018_5879;
const FIEMAP: c_ulong = 0xc020_660b;
const EPERM: i32 = 1;
const EFAULT: i32 = 14;
const ENOTTY: i32 = 25;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

const MIB: usize = 1 << 20;
/// The size of the file whose blocks are looked at.
const SIZE: usize = 8 * MIB;
/// The extents of it that are.
const EXTENTS: usize = 64;

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn seteuid(user: u32) -> c_int;
    fn sync();
}

/// Trims a range of `[start, len, shortest]` and returns how much it was.
fn trim(file: &File, mut range: [u64; 3]) -> io::Result<u64> {
    // SAFETY: the request takes three words.
    match unsafe { ioctl(file.as_raw_fd(), FITRIM, range.as_mut_ptr()) } {
        0 => Ok(range[1]),
        _ => Err(io::Error::last_os_error()),
    }
}

fn refused(result: io::Result<u64>, errno: i32, what: &str) {
    match result {
        Err(err) if err.raw_os_error() == Some(errno) => {}
        other => fail(format!("{what}: {other:?}, errno {errno} expected")),
    }
}

const ALL: [u64; 3] = [0, u64::MAX, 0];

fn main() {
    let root = must(File::open("/"), "opening the root");
    if std::env::args().nth(1).as_deref() == Some("forever") {
        loop {
            must(trim(&root, ALL), "FITRIM");
            must(fs::write("/trim-churn", [1; 5000]), "writing");
            must(fs::remove_file("/trim-churn"), "removing");
        }
    }
    // SAFETY: the program has one thread, and takes its user back.
    unsafe { seteuid(1000) };
    let as_user = trim(&root, ALL);
    // SAFETY: as above.
    unsafe { seteuid(0) };
    refused(as_user, EPERM, "FITRIM as a user");
    if fs::read_to_string("/etc/test-suite").is_ok_and(|suite| suite.trim() == "usb") {
        refused(trim(&root, ALL), EOPNOTSUPP, "FITRIM on a USB disk");
        return;
    }
    arguments(&root);
    gives_blocks_back(&root);
    among_writers(&root);
    ends_when_killed();
}

fn arguments(root: &File) {
    for (range, what) in [
        ([0, 1023, 0], "less than a block"),
        ([0, 0, 0], "nothing"),
        ([1 << 60, 1 << 30, 0], "a start past the end"),
        ([0, u64::MAX, 1 << 40], "runs longer than a group"),
    ] {
        refused(trim(root, range), EINVAL, what);
    }
    // SAFETY: the kernel refuses the address.
    let bad = unsafe { ioctl(root.as_raw_fd(), FITRIM, 8usize) };
    let bad = match bad {
        0 => Ok(0),
        _ => Err(io::Error::last_os_error()),
    };
    refused(bad, EFAULT, "a bad address");
    let proc = must(File::open("/proc"), "opening /proc");
    refused(trim(&proc, ALL), ENOTTY, "a filesystem without a disk");
    let null = must(File::open("/dev/null"), "opening /dev/null");
    refused(trim(&null, ALL), ENOTTY, "a device");
}

/// Where the first extents of `file` are on the filesystem's device, as
/// `(offset in the file, offset on the device, length)`. A Cairn volume does
/// not tell.
fn extents(file: &File) -> Vec<(u64, u64, u64)> {
    let mut map = [0u64; 4 + 7 * EXTENTS];
    map[1] = u64::MAX;
    map[2] = 1;
    map[3] = EXTENTS as u64;
    // SAFETY: the buffer has room for the extents it says it has.
    if unsafe { ioctl(file.as_raw_fd(), FIEMAP, map.as_mut_ptr()) } != 0 {
        let error = io::Error::last_os_error();
        if is_on_cairn() && error.raw_os_error() == Some(EOPNOTSUPP) {
            return Vec::new();
        }
        fail(format!("FIEMAP: {error}"));
    }
    let count = (map[2] >> 32) as usize;
    let found = map[4..].as_chunks::<7>().0.iter().take(count);
    found.map(|e| (e[0], e[1], e[2])).collect()
}

fn gives_blocks_back(root: &File) {
    let number = device::of("/");
    let node = format!("/dev/{}", device::name(number));
    let mut options = OpenOptions::new();
    let disk = must(
        options.read(true).custom_flags(O_DIRECT).open(&node),
        &format!("opening {node}"),
    );
    let mut rng = Rng(0x7472_696d);
    let kept = rng.bytes(MIB);
    let gone = rng.bytes(SIZE);
    must(fs::write("/trim-gone", &gone), "writing a file");
    must(fs::write("/trim-kept", &kept), "writing a file");
    let file = must(File::open("/trim-gone"), "opening the file");
    must(file.sync_all(), "fsync");
    let extents = extents(&file);
    drop(file);
    let read = |at: u64, len: u64| {
        let mut bytes = Aligned::new(len as usize);
        must(disk.read_exact_at(&mut bytes, at), "reading the disk");
        bytes
    };
    let mut seen = 0;
    for &(offset, at, len) in &extents {
        let want = &gone[offset as usize..][..len as usize];
        if *read(at, len) != *want {
            fail(format!("the file's bytes at {offset} are not at {at}"));
        }
        seen += len;
    }
    must(fs::remove_file("/trim-gone"), "removing the file");
    // SAFETY: a plain call.
    unsafe { sync() };

    let before = device::counters(number).discard_sectors;
    let trimmed = must(trim(root, ALL), "FITRIM");
    let discarded = (device::counters(number).discard_sectors - before) * 512;
    if trimmed < SIZE as u64 || discarded < trimmed {
        fail(format!("{trimmed} bytes trimmed, {discarded} discarded"));
    }
    // A few of the blocks may have a new owner by now.
    let zeros: u64 = extents
        .iter()
        .map(|&(_, at, len)| read(at, len).iter().filter(|&&byte| byte == 0).count() as u64)
        .sum();
    if zeros < seen / 10 * 9 {
        fail(format!("only {zeros} of {seen} trimmed bytes are zeros"));
    }
    let again = must(trim(root, ALL), "FITRIM once more");
    if again > trimmed / 2 {
        fail(format!("{again} bytes trimmed again after {trimmed}"));
    }
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");
    if must(fs::read("/trim-kept"), "reading the kept file") != kept {
        fail("a trim changed a file");
    }
    must(fs::remove_file("/trim-kept"), "removing the file");
}

/// Writes, syncs and removes files while another thread trims, and reads
/// each back from the disk.
fn among_writers(root: &File) {
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        let trims = scope.spawn(|| {
            let mut trims = 0;
            while !over.load(Ordering::Relaxed) {
                must(trim(root, ALL), "FITRIM among writers");
                trims += 1;
            }
            trims
        });
        let writers: Vec<_> = (0..3)
            .map(|writer| {
                scope.spawn(move || {
                    let mut rng = Rng(writer);
                    let end = Instant::now() + Duration::from_secs(1);
                    let mut n = 0;
                    while Instant::now() < end {
                        n += 1;
                        let path = format!("/trim-{writer}-{}", n % 4);
                        let len = 1 + rng.below(MIB);
                        let data = rng.bytes(len);
                        let _ = fs::remove_file(&path);
                        must(fs::write(&path, &data), "writing");
                        let mut options = OpenOptions::new();
                        let file = options.read(true).custom_flags(O_DIRECT).open(&path);
                        let file = must(file, "opening");
                        must(file.sync_all(), "fsync");
                        let mut back = Aligned::new(len.next_multiple_of(4096));
                        let got = must(file.read_at(&mut back, 0), "reading");
                        if got != len || back[..len] != data {
                            fail(format!("{path} lost its contents"));
                        }
                    }
                    for n in 0..4 {
                        let _ = fs::remove_file(format!("/trim-{writer}-{n}"));
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().expect("a writer");
        }
        over.store(true, Ordering::Relaxed);
        if trims.join().expect("the trimmer") == 0 {
            fail("no trim ended");
        }
    });
}

fn ends_when_killed() {
    let itself = must(std::env::current_exe(), "the program's name");
    let child = Command::new(itself).arg("forever").spawn();
    let mut child = must(child, "starting a trimmer");
    thread::sleep(Duration::from_millis(300));
    if let Some(status) = must(child.try_wait(), "wait") {
        fail(format!("the trimmer ended: {status}"));
    }
    must(child.kill(), "kill");
    let start = Instant::now();
    must(child.wait(), "wait");
    if start.elapsed() > Duration::from_secs(5) {
        fail("a killed trimmer went on");
    }
    let _ = fs::remove_file("/trim-churn");
}
