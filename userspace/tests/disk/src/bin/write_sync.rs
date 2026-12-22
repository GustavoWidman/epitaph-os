//! Writes on the root made durable without `fsync`: through `O_SYNC`,
//! `O_DSYNC` and `O_DIRECT` descriptors, `sync_file_range` and `syncfs`;
//! `statfs` counting the blocks and inodes a file takes and gives back; and
//! a second mount of the root device let go with `MNT_DETACH` while a file
//! on it is open. The files read back as a model of them says, from the
//! page cache and again after the cache is dropped, and stay under
//! `/written/sync` with a manifest xtask checks on the host.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;

use cases::fail;
use disk::{
    is_on_cairn, root,
    written::{finish, must, Model, Rng, PAGE},
};

const ROOT: &str = "/written/sync";
const O_DSYNC: c_int = 0o10000;
const O_SYNC: c_int = 0o4010000;
#[cfg(target_arch = "x86_64")]
const O_DIRECT: c_int = 0o40000;
#[cfg(target_arch = "aarch64")]
const O_DIRECT: c_int = 0o200000;
const SYNC_FILE_RANGE_WAIT_BEFORE: u32 = 1;
const SYNC_FILE_RANGE_WRITE: u32 = 2;
const SYNC_FILE_RANGE_WAIT_AFTER: u32 = 4;
const MNT_DETACH: c_int = 2;
const EINVAL: i32 = 22;
const EBUSY: i32 = 16;
const ENOENT: i32 = 2;
/// The block size of the disk root.
const BLOCK: u64 = 4096;

/// `struct statvfs` of a 64-bit target, as musl lays it out.
#[repr(C)]
#[derive(Default)]
struct Statvfs {
    bsize: c_ulong,
    frsize: c_ulong,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    favail: u64,
    fsid: c_ulong,
    flag: c_ulong,
    namemax: c_ulong,
    reserved: [c_int; 6],
}

extern "C" {
    fn sync_file_range(fd: c_int, offset: i64, len: i64, flags: u32) -> c_int;
    fn syncfs(fd: c_int) -> c_int;
    fn fstatvfs(fd: c_int, buf: *mut Statvfs) -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        fstype: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn umount2(target: *const c_char, flags: c_int) -> c_int;
}

fn c(text: &str) -> CString {
    CString::new(text).expect("no NUL")
}

fn check(ret: c_int, what: &str) {
    if ret != 0 {
        fail(format!("{what} failed: {}", io::Error::last_os_error()));
    }
}

fn errno() -> Option<i32> {
    io::Error::last_os_error().raw_os_error()
}

fn open(path: &str, flags: c_int) -> File {
    must(
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .custom_flags(flags)
            .open(path),
        &format!("opening {path} with flags {flags:#o}"),
    )
}

/// Writes through descriptors that make each write durable as it returns.
fn sync_flags(model: &mut Model, rng: &mut Rng) {
    for (name, flags) in [("osync", O_SYNC), ("odsync", O_DSYNC)] {
        let path = format!("{ROOT}/{name}");
        let file = open(&path, flags);
        let mut data = Vec::new();
        for _ in 0..8 {
            let len = 1 + rng.below(3 * PAGE);
            let chunk = rng.bytes(len);
            must(
                file.write_all_at(&chunk, data.len() as u64),
                &format!("writing {path}"),
            );
            data.extend_from_slice(&chunk);
        }
        let at = rng.below(data.len());
        let patch = rng.bytes(100);
        must(file.write_all_at(&patch, at as u64), "overwriting");
        if data.len() < at + patch.len() {
            data.resize(at + patch.len(), 0);
        }
        data[at..at + patch.len()].copy_from_slice(&patch);
        model.insert(path, data);
    }
}

/// Writes and reads back through an `O_DIRECT` descriptor from memory
/// aligned to the page, in whole blocks.
fn direct(model: &mut Model, rng: &mut Rng) {
    let path = format!("{ROOT}/odirect");
    let file = open(&path, O_DIRECT);
    let len = 16 * PAGE;
    let layout = Layout::from_size_align(len, PAGE).expect("a valid layout");
    // SAFETY: the layout has a non-zero size.
    let buffer = unsafe { alloc_zeroed(layout) };
    if buffer.is_null() {
        fail("no memory for an aligned buffer");
    }
    // SAFETY: `buffer` holds `len` bytes, freed only at the end.
    let aligned = unsafe { std::slice::from_raw_parts_mut(buffer, len) };
    let mut data = vec![0u8; 3 * len];
    for at in [0, 2 * len, len] {
        aligned.copy_from_slice(&rng.bytes(len));
        must(file.write_all_at(aligned, at as u64), "an O_DIRECT write");
        data[at..at + len].copy_from_slice(aligned);
    }
    aligned.fill(0);
    must(file.read_exact_at(aligned, len as u64), "an O_DIRECT read");
    if aligned[..] != data[len..2 * len] {
        fail("an O_DIRECT read differs from what was written");
    }
    // SAFETY: allocated above with `layout`.
    unsafe { dealloc(buffer, layout) };
    model.insert(path, data);
}

/// `sync_file_range` that writes and waits, and its argument checks.
fn ranged(model: &mut Model, rng: &mut Rng) {
    let path = format!("{ROOT}/ranged");
    let data = rng.bytes(40 * PAGE + 123);
    must(fs::write(&path, &data), &format!("writing {path}"));
    let file = must(File::open(&path), "opening the ranged file");
    let fd = file.as_raw_fd();
    let all = SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;
    // SAFETY: plain calls on an open descriptor.
    check(
        unsafe { sync_file_range(fd, 0, 0, all) },
        "sync_file_range of all",
    );
    check(
        unsafe { sync_file_range(fd, PAGE as i64, PAGE as i64, SYNC_FILE_RANGE_WRITE) },
        "sync_file_range of a page",
    );
    for (offset, len, flags) in [(0, 0, 8), (-1, 0, all), (0, -1, all)] {
        // SAFETY: as above.
        if unsafe { sync_file_range(fd, offset, len, flags) } != -1 || errno() != Some(EINVAL) {
            fail(format!(
                "sync_file_range({offset}, {len}, {flags}) did not fail with EINVAL"
            ));
        }
    }
    // SAFETY: as above.
    check(unsafe { syncfs(fd) }, "syncfs");
    model.insert(path, data);
}

fn statvfs(file: &File) -> Statvfs {
    let mut stats = Statvfs::default();
    // SAFETY: `stats` is a `struct statvfs` the call fills.
    check(
        unsafe { fstatvfs(file.as_raw_fd(), &mut stats) },
        "fstatvfs",
    );
    stats
}

/// `statfs` counts the blocks and inode a synced file takes, and has them
/// back once the file is removed and synced.
///
/// Cairn counts the blocks of files as they change, but those of its tree as
/// the last checkpoint wrote it. A checkpoint between two counts adds what the
/// tree grew or shrank by since the one before, whatever file did that. The
/// next comes after 30 seconds or many more changes, so of two rounds in a row
/// one has none, and there the counts are exact. A file that loses blocks does
/// so in both.
fn counts(rng: &mut Rng) {
    let root = must(File::open("/"), "opening /");
    let data = rng.bytes(4 << 20);
    let first = count_a_file(&root, &data);
    if first.is_ok() || (is_on_cairn() && count_a_file(&root, &data).is_ok()) {
        return;
    }
    fail(first.unwrap_err());
}

/// Counts what is free before a file with `data` comes, while it is there and
/// after it went. Cairn has no limit of inodes and says that there are none.
fn count_a_file(root: &File, data: &[u8]) -> Result<(), String> {
    let path = format!("{ROOT}/counted");
    let before = statvfs(root);
    if before.bsize != BLOCK || before.blocks == 0 || before.bfree > before.blocks {
        fail(format!(
            "statfs of / gave {} blocks of {}, {} free",
            before.blocks, before.bsize, before.bfree
        ));
    }
    must(fs::write(&path, data), "writing the counted file");
    must(
        File::open(&path).and_then(|file| file.sync_all()),
        "fsync of the counted file",
    );
    let during = statvfs(root);
    must(fs::remove_file(&path), "removing the counted file");
    // SAFETY: a plain call on an open descriptor.
    check(unsafe { syncfs(root.as_raw_fd()) }, "syncfs");
    let after = statvfs(root);

    let len = data.len() as u64 / BLOCK;
    let taken = before.bfree as i64 - during.bfree as i64;
    let (is_right, inode) = match is_on_cairn() {
        true => (taken == len as i64, 0),
        // ext4 may need blocks for the extents too.
        false => (taken >= len as i64, 1),
    };
    if !is_right || before.ffree != during.ffree + inode {
        return Err(format!(
            "a file of {len} blocks took {taken} blocks and {} inodes in statfs",
            before.ffree as i64 - during.ffree as i64
        ));
    }
    if after.bfree != before.bfree || after.ffree != before.ffree {
        return Err(format!(
            "statfs did not get the counted file back: {} free blocks and {} free inodes, from {} and {}",
            after.bfree, after.ffree, before.bfree, before.ffree
        ));
    }
    Ok(())
}

/// Mounts the root's device a second time, opens a file through it, and
/// lets the mount go with `MNT_DETACH` while the file stays readable.
fn detach(model: &Model) {
    let (device, fstype) = root();
    let target = "/tmp/again";
    must(
        fs::create_dir_all(target),
        "creating the second mount point",
    );
    let (source, at, fstype) = (c(&device), c(target), c(&fstype));
    // SAFETY: the strings are NUL-terminated; neither type takes data here.
    check(
        unsafe {
            mount(
                source.as_ptr(),
                at.as_ptr(),
                fstype.as_ptr(),
                0,
                std::ptr::null(),
            )
        },
        &format!("mounting {device} again"),
    );
    let (path, want) = model.iter().next().expect("a modelled file");
    let mut file = must(
        File::open(format!("{target}{path}")),
        "opening a file through the second mount",
    );
    // SAFETY: the string is NUL-terminated.
    if unsafe { umount2(at.as_ptr(), 0) } != -1 || errno() != Some(EBUSY) {
        fail("unmounting with a file open did not fail with EBUSY");
    }
    // SAFETY: as above.
    check(
        unsafe { umount2(at.as_ptr(), MNT_DETACH) },
        "umount2 with MNT_DETACH",
    );
    match fs::metadata(format!("{target}{path}")) {
        Err(err) if err.raw_os_error() == Some(ENOENT) => {}
        other => fail(format!(
            "{target}{path} after the detach gave {other:?}, not ENOENT"
        )),
    }
    let mut got = Vec::new();
    must(
        file.read_to_end(&mut got),
        "reading the open file after the detach",
    );
    if &got != want {
        fail("the open file read otherwise after the detach");
    }
}

fn main() {
    let mut rng = Rng(0x7379_6e63);
    let mut model = Model::new();
    must(fs::create_dir_all(ROOT), "creating /written/sync");
    sync_flags(&mut model, &mut rng);
    direct(&mut model, &mut rng);
    ranged(&mut model, &mut rng);
    counts(&mut rng);
    detach(&model);
    finish(&model, ROOT);
}
