//! Mappings of a file: a store through `MAP_SHARED` is the file's content
//! for `read` and for another process's mapping, a store through
//! `MAP_PRIVATE` stays private, and a page a truncate cut off raises
//! `SIGBUS`.

use std::ffi::{c_int, c_void};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;

use cases::raw::ENOMEM;
use cases::{fail, sys};

const PAGE: usize = 4096;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 1;
const MAP_PRIVATE: c_int = 2;
const MAP_FAILED: *mut c_void = !0 as *mut c_void;
const MS_SYNC: c_int = 4;
const SIGBUS: c_int = 7;

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
    fn msync(addr: *mut c_void, len: usize, flags: c_int) -> c_int;
}

/// `len` bytes of `file` at offset 0, read and write, `flags` sharing.
fn map(file: &File, len: usize, flags: c_int) -> &'static mut [u8] {
    // SAFETY: a fresh mapping the kernel places; nothing else refers to it.
    let addr = unsafe {
        mmap(
            std::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            flags,
            file.as_raw_fd(),
            0,
        )
    };
    if addr == MAP_FAILED {
        fail(format!("mmap failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: the mapping is `len` bytes, readable and writable, and lives
    // until the process exits or unmaps it.
    unsafe { std::slice::from_raw_parts_mut(addr.cast(), len) }
}

fn read_at(file: &File, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0; len];
    if let Err(err) = file.read_exact_at(&mut buf, offset) {
        fail(format!("pread at {offset} failed: {err}"));
    }
    buf
}

fn main() {
    let path = format!("/tmp/file_mapping.{}", std::process::id());
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap_or_else(|err| fail(format!("could not create {path}: {err}")));
    let mut contents = vec![b'.'; 2 * PAGE];
    contents[PAGE..PAGE + 6].copy_from_slice(b"second");
    file.write_all_at(&contents, 0)
        .unwrap_or_else(|err| fail(format!("could not write {path}: {err}")));

    let shared = map(&file, 2 * PAGE, MAP_SHARED);
    let private = map(&file, 2 * PAGE, MAP_PRIVATE);
    if &shared[PAGE..PAGE + 6] != b"second" || &private[PAGE..PAGE + 6] != b"second" {
        fail("a mapping does not show the file's bytes");
    }

    shared[..6].copy_from_slice(b"shared");
    if read_at(&file, 0, 6) != b"shared" {
        fail("a store through MAP_SHARED did not reach read()");
    }
    // SAFETY: `shared` is a whole mapping of two pages.
    if unsafe { msync(shared.as_mut_ptr().cast(), 2 * PAGE, MS_SYNC) } != 0 {
        fail(format!("msync failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: as above. The kernel only looks at the range.
    let synced = unsafe { msync(shared.as_mut_ptr().cast(), usize::MAX, MS_SYNC) };
    let error = io::Error::last_os_error().raw_os_error();
    if (synced, error) != (-1, Some(ENOMEM)) {
        fail(format!("msync of a length that wraps: {synced}, {error:?}"));
    }

    private[PAGE..PAGE + 7].copy_from_slice(b"private");
    if read_at(&file, PAGE as u64, 7) != b"second." || &shared[PAGE..PAGE + 7] != b"second." {
        fail("a store through MAP_PRIVATE reached the file");
    }
    file.write_all_at(b"pwrite", 6)
        .unwrap_or_else(|err| fail(format!("pwrite failed: {err}")));
    if &shared[6..12] != b"pwrite" {
        fail("a MAP_SHARED mapping does not show a later write()");
    }

    // Each process maps the file on its own; each sees the other's stores.
    let (to_child, from_parent) = sys::pipe_pair();
    let (to_parent, from_child) = sys::pipe_pair();
    let child = sys::spawn(|| {
        let file = File::options().read(true).write(true).open(&path).unwrap();
        let mine = map(&file, 2 * PAGE, MAP_SHARED);
        mine[100..105].copy_from_slice(b"child");
        let _ = sys::write_all(from_child, b"x");
        let mut byte = [0u8];
        // SAFETY: `byte` is valid for one byte.
        unsafe { sys::read(to_child, byte.as_mut_ptr().cast(), 1) };
        c_int::from(&mine[200..206] != b"parent")
    });
    let mut byte = [0u8];
    // SAFETY: `byte` is valid for one byte.
    unsafe { sys::read(to_parent, byte.as_mut_ptr().cast(), 1) };
    if &shared[100..105] != b"child" {
        fail("a child's store through its own MAP_SHARED mapping is not visible");
    }
    shared[200..206].copy_from_slice(b"parent");
    let _ = sys::write_all(from_parent, b"x");
    if sys::exit_code(sys::wait(child)) != Some(0) {
        fail("the child did not see the parent's store through MAP_SHARED");
    }

    // A page a truncate cut off is gone from every mapping: touching it
    // raises SIGBUS.
    file.set_len(PAGE as u64)
        .unwrap_or_else(|err| fail(format!("ftruncate failed: {err}")));
    let child = sys::spawn(|| {
        let last = std::hint::black_box(&shared[PAGE]);
        c_int::from(*last)
    });
    let status = sys::wait(child);
    if sys::term_signal(status) != Some(SIGBUS) {
        fail(format!(
            "touching a page past the end of a truncated file ended with status {status:#x}, not SIGBUS"
        ));
    }

    // SAFETY: both mappings are whole and nothing uses them afterwards.
    unsafe {
        munmap(shared.as_mut_ptr().cast(), 2 * PAGE);
        munmap(private.as_mut_ptr().cast(), 2 * PAGE);
    }
    drop(file);
    let _ = fs::remove_file(&path);
}
