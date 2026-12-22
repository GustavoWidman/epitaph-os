//! A large file on the ext4 root written in order and synced, overwritten
//! at random, truncated and grown past a hole; `fallocate` that allocates,
//! punches a hole and zeroes a range; stores through a shared writable
//! mapping before and after `msync`; and extended attributes set, replaced
//! and removed. Everything reads back as a model of it says, from the page
//! cache and again after the cache is dropped, and stays under
//! `/written/data` with a manifest xtask checks on the host.

use std::ffi::{c_char, c_int, c_void, CString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::io::AsRawFd;

use cases::fail;
use disk::{
    is_on_cairn,
    written::{finish, must, set_len, write_at, write_new, Model, Rng, PAGE},
};

const ROOT: &str = "/written/data";
const BIG_BYTES: usize = 24 << 20;
const OVERWRITES: usize = 300;
const EOPNOTSUPP: i32 = 95;
const FALLOC_FL_KEEP_SIZE: c_int = 1;
const FALLOC_FL_PUNCH_HOLE: c_int = 2;
const FALLOC_FL_ZERO_RANGE: c_int = 0x10;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 1;
const MAP_FAILED: *mut c_void = !0 as *mut c_void;
const MS_SYNC: c_int = 4;
const XATTR_CREATE: c_int = 1;
const XATTR_REPLACE: c_int = 2;
const EEXIST: i32 = 17;
const ENODATA: i32 = 61;

extern "C" {
    fn fallocate(fd: c_int, mode: c_int, offset: i64, len: i64) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn msync(addr: *mut c_void, len: usize, flags: c_int) -> c_int;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn setxattr(
        path: *const c_char,
        name: *const c_char,
        value: *const c_void,
        size: usize,
        flags: c_int,
    ) -> c_int;
    fn getxattr(path: *const c_char, name: *const c_char, value: *mut c_void, size: usize)
        -> isize;
    fn removexattr(path: *const c_char, name: *const c_char) -> c_int;
}

fn c(text: &str) -> CString {
    CString::new(text).expect("no NUL")
}

fn check(ret: c_int, what: &str) {
    if ret != 0 {
        fail(format!("{what} failed: {}", io::Error::last_os_error()));
    }
}

/// Allocates, zeroes or frees a range. A Cairn volume only frees, and refuses
/// the rest without a change.
fn falloc(file: &File, mode: c_int, offset: usize, len: usize) {
    // SAFETY: a plain call on an open descriptor.
    let ret = unsafe { fallocate(file.as_raw_fd(), mode, offset as i64, len as i64) };
    if mode & FALLOC_FL_PUNCH_HOLE == 0 && is_on_cairn() {
        if ret != -1 || io::Error::last_os_error().raw_os_error() != Some(EOPNOTSUPP) {
            fail(format!("fallocate mode {mode:#x} gave {ret} on Cairn"));
        }
        return;
    }
    check(ret, &format!("fallocate mode {mode:#x} at {offset}+{len}"));
}

fn big(model: &mut Model, rng: &mut Rng) {
    let path = format!("{ROOT}/big");
    let file = must(File::create(&path), "creating the big file");
    model.insert(path.clone(), Vec::new());
    let chunk = rng.bytes(1 << 20);
    for at in (0..BIG_BYTES).step_by(chunk.len()) {
        write_at(model, &file, &path, at, &chunk);
    }
    must(file.sync_all(), "fsync of the big file");
    for _ in 0..OVERWRITES {
        let len = 1 + rng.below(20_000);
        let at = rng.below(BIG_BYTES + 10_000);
        let data = rng.bytes(len);
        write_at(model, &file, &path, at, &data);
    }
    must(file.sync_data(), "fdatasync of the big file");
    let len = BIG_BYTES - 3 * PAGE - 123;
    set_len(model, &file, &path, len);
    // A hole past the end, then data after it.
    set_len(model, &file, &path, len + 5 * PAGE);
    write_at(model, &file, &path, len + 7 * PAGE + 9, b"after a hole");
    // Linux now and then loses a page alone after a hole that `sync` writes
    // out, and shows what a removed file left in its block.
    must(file.sync_all(), "fsync of the page after the hole");
}

fn fallocates(model: &mut Model, rng: &mut Rng) {
    let path = format!("{ROOT}/fallocated");
    let file = must(
        OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path),
        "creating the fallocated file",
    );
    model.insert(path.clone(), Vec::new());
    falloc(&file, 0, 0, 64 * PAGE);
    model.get_mut(&path).unwrap().resize(64 * PAGE, 0);
    let data = rng.bytes(64 * PAGE);
    write_at(model, &file, &path, 0, &data);
    falloc(
        &file,
        FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
        5 * PAGE + 7,
        9 * PAGE,
    );
    model.get_mut(&path).unwrap()[5 * PAGE + 7..14 * PAGE + 7].fill(0);
    falloc(&file, FALLOC_FL_ZERO_RANGE, 30 * PAGE + 11, 3 * PAGE);
    if !is_on_cairn() {
        model.get_mut(&path).unwrap()[30 * PAGE + 11..33 * PAGE + 11].fill(0);
    }
    // Past the end with KEEP_SIZE: the size stays.
    falloc(&file, FALLOC_FL_KEEP_SIZE, 64 * PAGE, 16 * PAGE);
    must(file.sync_all(), "fsync of the fallocated file");
    let size = must(file.metadata(), "stat").len();
    if size != 64 * PAGE as u64 {
        fail(format!("fallocate with KEEP_SIZE made the size {size}"));
    }
}

fn shared_mapping(model: &mut Model, rng: &mut Rng) {
    let path = format!("{ROOT}/mapped");
    let len = 16 * PAGE;
    write_new(model, path.clone(), rng.bytes(len));
    let file = must(
        OpenOptions::new().read(true).write(true).open(&path),
        "opening the mapped file",
    );
    // SAFETY: a fresh mapping the kernel places; only this function uses it.
    let addr = unsafe {
        mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if addr == MAP_FAILED {
        fail(format!("mmap failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: the mapping is `len` bytes, readable and writable.
    let map = unsafe { std::slice::from_raw_parts_mut(addr.cast::<u8>(), len) };
    for page in (0..16).step_by(3) {
        let data = rng.bytes(100);
        let at = page * PAGE + 50;
        map[at..at + 100].copy_from_slice(&data);
        model.get_mut(&path).unwrap()[at..at + 100].copy_from_slice(&data);
    }
    // SAFETY: the whole mapping, still mapped.
    check(unsafe { msync(addr, len, MS_SYNC) }, "msync");
    // Stores after a sync dirty the page again.
    map[2 * PAGE..2 * PAGE + 5].copy_from_slice(b"again");
    model.get_mut(&path).unwrap()[2 * PAGE..2 * PAGE + 5].copy_from_slice(b"again");
    // SAFETY: the whole mapping; nothing refers to it after this.
    check(unsafe { munmap(addr, len) }, "munmap");
}

fn xattrs(model: &mut Model, rng: &mut Rng) {
    let file = format!("{ROOT}/attributed");
    write_new(model, file.clone(), rng.bytes(3000));
    let path = c(&file);
    let set = |name: &str, value: &[u8], flags: c_int| {
        let name = c(name);
        // SAFETY: the strings are NUL-terminated; the value has its length.
        unsafe {
            setxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                flags,
            )
        }
    };
    let get = |name: &str| -> io::Result<Vec<u8>> {
        let name = c(name);
        let mut buf = vec![0u8; 2048];
        // SAFETY: the strings are NUL-terminated; `buf` has its length.
        let n = unsafe {
            getxattr(
                path.as_ptr(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(n as usize);
        Ok(buf)
    };
    let big = vec![b'v'; 1500];
    check(set("user.small", b"one", 0), "setxattr user.small");
    check(set("user.big", &big, XATTR_CREATE), "setxattr user.big");
    if set("user.small", b"x", XATTR_CREATE) != -1
        || io::Error::last_os_error().raw_os_error() != Some(EEXIST)
    {
        fail("XATTR_CREATE of an existing name did not fail with EEXIST");
    }
    check(set("user.small", b"two", XATTR_REPLACE), "XATTR_REPLACE");
    let name = c("user.big");
    // SAFETY: both strings are NUL-terminated.
    check(
        unsafe { removexattr(path.as_ptr(), name.as_ptr()) },
        "removexattr",
    );
    match (get("user.small"), get("user.big")) {
        (Ok(small), Err(err)) if small == b"two" && err.raw_os_error() == Some(ENODATA) => {}
        other => fail(format!("the extended attributes read back as {other:?}")),
    }
}

fn main() {
    let mut rng = Rng(0x6461_7461);
    let mut model = Model::new();
    must(fs::create_dir_all(ROOT), "creating /written/data");
    big(&mut model, &mut rng);
    fallocates(&mut model, &mut rng);
    shared_mapping(&mut model, &mut rng);
    xattrs(&mut model, &mut rng);
    finish(&model, ROOT);
}
