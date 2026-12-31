// standalone: Declares pread with different Rust types from other tests.
//! memfd_create: a file in memory that reads and writes like any other,
//! maps shared between processes, and takes seals.

use std::ffi::c_void;

use cases::ev::*;
use cases::{fail, sys};

const MFD_CLOEXEC: u32 = 1;
const MFD_ALLOW_SEALING: u32 = 2;
const F_GETFD: i32 = 1;
const F_ADD_SEALS: i32 = 1033;
const F_GET_SEALS: i32 = 1034;
const F_SEAL_SEAL: i32 = 1;
const F_SEAL_SHRINK: i32 = 2;
const F_SEAL_GROW: i32 = 4;
const F_SEAL_WRITE: i32 = 8;
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_SHARED: i32 = 1;
const EBUSY: i32 = 16;
const EACCES: i32 = 13;
const SIZE: usize = 8192;

extern "C" {
    fn memfd_create(name: *const u8, flags: u32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn ftruncate(fd: i32, len: i64) -> i32;
    fn pread(fd: i32, buf: *mut c_void, count: usize, offset: i64) -> isize;
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64)
        -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
}

fn create(name: &str, flags: u32) -> i32 {
    let name = format!("{name}\0");
    // SAFETY: `name` ends in a NUL.
    must(
        unsafe { memfd_create(name.as_ptr(), flags) } as isize,
        "memfd_create",
    ) as i32
}

fn map(fd: i32, prot: i32) -> Result<*mut u8, i32> {
    // SAFETY: a new mapping of a file this test owns.
    let at = unsafe { mmap(std::ptr::null_mut(), SIZE, prot, MAP_SHARED, fd, 0) };
    if at as isize == -1 {
        Err(sys::errno())
    } else {
        Ok(at.cast())
    }
}

fn unmap(at: *mut u8) {
    // SAFETY: `at` is a mapping of SIZE bytes this test made.
    must(unsafe { munmap(at.cast(), SIZE) } as isize, "munmap");
}

fn add_seals(fd: i32, seals: i32) -> isize {
    // SAFETY: plain call.
    unsafe { fcntl(fd, F_ADD_SEALS, seals) as isize }
}

fn seals(fd: i32) -> i32 {
    // SAFETY: plain call.
    must(unsafe { fcntl(fd, F_GET_SEALS) } as isize, "F_GET_SEALS") as i32
}

fn truncate(fd: i32, len: i64) -> isize {
    // SAFETY: plain call.
    unsafe { ftruncate(fd, len) as isize }
}

fn main() {
    let fd = create("test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    file_like(fd);
    shared(fd);
    sealed(fd);
    sealed_program();
    unsealable();
    policy();
}

fn file_like(fd: i32) {
    // SAFETY: plain call.
    if unsafe { fcntl(fd, F_GETFD) } & 1 == 0 {
        fail("MFD_CLOEXEC left the descriptor open across exec");
    }
    let link = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap_or_else(|err| fail(err));
    if link.to_str() != Some("/memfd:test (deleted)") {
        fail(format!("the descriptor links to {link:?}"));
    }
    write_bytes(fd, b"hello");
    must(truncate(fd, SIZE as i64), "ftruncate");
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::MetadataExt;
    // SAFETY: `fd` is open; ManuallyDrop keeps it open after the stat.
    let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
    let meta = file.metadata().unwrap_or_else(|err| fail(err));
    if !meta.is_file() || meta.len() != SIZE as u64 || meta.mode() & 0o777 != 0o777 {
        fail(format!(
            "a memfd stats as mode {:o} size {}",
            meta.mode(),
            meta.len()
        ));
    }
    if meta.nlink() != 0 {
        fail(format!("a memfd has {} links", meta.nlink()));
    }
    if seals(fd) != 0 {
        fail(format!("a new sealable memfd has seals {:#x}", seals(fd)));
    }
}

/// A shared mapping is the file: a write through the mapping in another
/// process reads back through the descriptor.
fn shared(fd: i32) {
    let at = map(fd, PROT_READ | PROT_WRITE).unwrap_or_else(|err| fail(format!("mmap: {err}")));
    // SAFETY: the mapping is SIZE bytes long.
    let page = unsafe { std::slice::from_raw_parts_mut(at, SIZE) };
    if &page[..5] != b"hello" {
        fail(format!("the mapping starts with {:?}", &page[..5]));
    }
    let child = sys::spawn(|| {
        page[SIZE - 5..].copy_from_slice(b"child");
        0
    });
    sys::wait(child);
    let mut tail = [0u8; 5];
    // SAFETY: `tail` is valid for its length.
    unsafe { pread(fd, tail.as_mut_ptr().cast(), 5, (SIZE - 5) as i64) };
    if &tail != b"child" {
        fail(format!(
            "the child's write through the mapping read back as {tail:?}"
        ));
    }
    must_fail(
        add_seals(fd, F_SEAL_WRITE),
        EBUSY,
        "F_SEAL_WRITE with a writable mapping",
    );
    unmap(at);
}

fn sealed(fd: i32) {
    must(add_seals(fd, F_SEAL_SHRINK | F_SEAL_GROW), "F_ADD_SEALS");
    must_fail(truncate(fd, 10), EPERM, "shrinking a shrink-sealed file");
    must_fail(
        truncate(fd, SIZE as i64 * 2),
        EPERM,
        "growing a grow-sealed file",
    );
    must(add_seals(fd, F_SEAL_WRITE), "F_SEAL_WRITE once unmapped");
    must_fail(write_bytes(fd, b"x"), EPERM, "writing a write-sealed file");
    match map(fd, PROT_READ | PROT_WRITE) {
        Err(EPERM) => {}
        other => fail(format!(
            "a writable shared map of a sealed file gave {other:?}"
        )),
    }
    let at = map(fd, PROT_READ).unwrap_or_else(|err| fail(format!("a read-only map: {err}")));
    // SAFETY: `at` is a mapping of SIZE bytes this test made.
    must_fail(
        unsafe { mprotect(at.cast(), SIZE, PROT_READ | PROT_WRITE) } as isize,
        EACCES,
        "making a sealed file's mapping writable",
    );
    unmap(at);
    must(add_seals(fd, F_SEAL_SEAL), "F_SEAL_SEAL");
    must_fail(
        add_seals(fd, F_SEAL_SHRINK),
        EPERM,
        "sealing after F_SEAL_SEAL",
    );
    let all = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    if seals(fd) != all {
        fail(format!(
            "the seals read {:#x}, expected {all:#x}",
            seals(fd)
        ));
    }
}

/// A program that stays executable stays as it is.
fn sealed_program() {
    const F_SEAL_FUTURE_WRITE: i32 = 0x10;
    const F_SEAL_EXEC: i32 = 0x20;
    let fd = create("program", MFD_ALLOW_SEALING);
    must(add_seals(fd, F_SEAL_EXEC), "F_SEAL_EXEC");
    let writing = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;
    if seals(fd) != F_SEAL_EXEC | writing {
        fail(format!("F_SEAL_EXEC made the seals {:#x}", seals(fd)));
    }
}

/// `vm.memfd_noexec` says what one is that says nothing of running it, and
/// whether one that may be run is refused.
fn policy() {
    const SETTING: &str = "/proc/sys/vm/memfd_noexec";
    const MFD_NOEXEC_SEAL: u32 = 8;
    const MFD_EXEC: u32 = 0x10;
    const F_SEAL_EXEC: i32 = 0x20;
    let is_kept_from_running = |flags| {
        // SAFETY: the name ends in a NUL.
        let fd = unsafe { memfd_create(c"policy".as_ptr().cast(), flags) };
        match fd {
            -1 => Err(sys::errno()),
            fd => Ok(seals(fd) & F_SEAL_EXEC != 0),
        }
    };
    let expected = [
        ("1", [Ok(true), Ok(false), Ok(true)]),
        ("2", [Ok(true), Err(EACCES), Ok(true)]),
        ("0", [Ok(false), Ok(false), Ok(true)]),
    ];
    for (value, expected) in expected {
        if let Err(err) = std::fs::write(SETTING, value) {
            fail(format!("{SETTING}: {err}"));
        }
        let got = [0, MFD_EXEC, MFD_NOEXEC_SEAL].map(is_kept_from_running);
        if got != expected {
            fail(format!("with {value} there are {got:?}"));
        }
    }
    if std::fs::write(SETTING, "3").is_ok() {
        fail(format!("{SETTING} is 3"));
    }
}

fn unsealable() {
    let fd = create("plain", 0);
    if seals(fd) != F_SEAL_SEAL {
        fail(format!(
            "a memfd without MFD_ALLOW_SEALING has seals {:#x}",
            seals(fd)
        ));
    }
    must_fail(
        add_seals(fd, F_SEAL_GROW),
        EPERM,
        "sealing a memfd that takes no seals",
    );
    must(truncate(fd, 100), "ftruncate");
}
