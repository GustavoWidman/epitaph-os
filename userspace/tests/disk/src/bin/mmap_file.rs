//! Mappings of files on the read-only ext4 root: a shared mapping of all of
//! `/fixtures/random` holds what `read` returns, a private writable mapping
//! takes stores that neither the file nor another mapping sees, a mapping
//! of a file kept inline in its inode holds the file and zeros after it, and
//! a shared writable mapping of a file opened read-only is refused.

use std::ffi::{c_int, c_void};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::os::unix::io::AsRawFd;

use cases::fail;
use disk::{random_byte, RANDOM_BYTES, RANDOM_PATH};

const PAGE: usize = 4096;
const CHUNK: usize = 1 << 20;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 1;
const MAP_PRIVATE: c_int = 2;
const MAP_FAILED: *mut c_void = !0 as *mut c_void;
const EACCES: i32 = 13;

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
}

/// `len` bytes of `file` from `offset`, mapped with `prot` and `flags`.
fn map(
    file: &File,
    len: usize,
    offset: u64,
    prot: c_int,
    flags: c_int,
) -> io::Result<&'static mut [u8]> {
    // SAFETY: a fresh mapping the kernel places; nothing else refers to it.
    let addr = unsafe {
        mmap(
            std::ptr::null_mut(),
            len,
            prot,
            flags,
            file.as_raw_fd(),
            offset as i64,
        )
    };
    if addr == MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the mapping is `len` bytes, readable, and lives until `unmap`.
    Ok(unsafe { std::slice::from_raw_parts_mut(addr.cast(), len) })
}

fn unmap(mapping: &mut [u8]) {
    // SAFETY: `mapping` is a whole mapping from `map`, not used after this.
    if unsafe { munmap(mapping.as_mut_ptr().cast(), mapping.len()) } != 0 {
        fail(format!("munmap failed: {}", io::Error::last_os_error()));
    }
}

fn open(path: &str) -> File {
    File::open(path).unwrap_or_else(|err| fail(format!("cannot open {path}: {err}")))
}

fn main() {
    let file = open(RANDOM_PATH);
    let len = RANDOM_BYTES as usize;

    let shared = map(&file, len, 0, PROT_READ, MAP_SHARED)
        .unwrap_or_else(|err| fail(format!("mmap of {RANDOM_PATH} failed: {err}")));
    let mut reader = open(RANDOM_PATH);
    let mut chunk = vec![0; CHUNK];
    for start in (0..len).step_by(CHUNK) {
        reader
            .read_exact(&mut chunk)
            .unwrap_or_else(|err| fail(format!("read at {start} failed: {err}")));
        if shared[start..start + CHUNK] != chunk[..] {
            fail(format!("the mapping and read differ in the MiB at {start}"));
        }
    }
    for offset in (0..len).step_by(PAGE * 251) {
        if shared[offset] != random_byte(offset as u64) {
            fail(format!(
                "byte {offset} of {RANDOM_PATH} is not the fixture's"
            ));
        }
    }

    // Stores to a private mapping stay in it.
    let offset = 32 * CHUNK as u64;
    let private = map(&file, CHUNK, offset, PROT_READ | PROT_WRITE, MAP_PRIVATE)
        .unwrap_or_else(|err| fail(format!("private mmap failed: {err}")));
    for page in private.chunks_mut(PAGE) {
        page[..8].copy_from_slice(b"private!");
    }
    if private.chunks(PAGE).any(|page| &page[..8] != b"private!") {
        fail("the private mapping lost a store");
    }
    let mut on_disk = vec![0; CHUNK];
    file.read_exact_at(&mut on_disk, offset)
        .unwrap_or_else(|err| fail(format!("read at {offset} failed: {err}")));
    if on_disk[..] != shared[offset as usize..offset as usize + CHUNK] {
        fail("a store to a private mapping reached the file or the shared mapping");
    }
    if on_disk[PAGE + 1] != random_byte(offset + PAGE as u64 + 1) {
        fail("the file changed under a private mapping");
    }
    unmap(private);
    unmap(shared);

    // A file with its data in the inode maps like any other.
    let inline = open("/fixtures/files/small");
    let page = map(&inline, PAGE, 0, PROT_READ, MAP_PRIVATE)
        .unwrap_or_else(|err| fail(format!("mmap of an inline file failed: {err}")));
    if &page[..12] != b"hello, ext4\n" || page[12..].iter().any(|&byte| byte != 0) {
        fail(format!(
            "the inline file maps as {:?}",
            String::from_utf8_lossy(&page[..32])
        ));
    }
    unmap(page);

    match map(&file, PAGE, 0, PROT_READ | PROT_WRITE, MAP_SHARED) {
        Err(err) if err.raw_os_error() == Some(EACCES) => {}
        Err(err) => fail(format!(
            "a shared writable mapping of a read-only file failed with {err}, not EACCES"
        )),
        Ok(_) => fail("a shared writable mapping of a file opened read-only succeeded"),
    }
}
