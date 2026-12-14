//! A shared mapping of a file opened read-only can never become writable:
//! `mmap` with `PROT_WRITE` and a later `mprotect` to `PROT_WRITE` both fail
//! with `EACCES`, and the file keeps its contents. A private mapping of the
//! same descriptor may turn writable, and its stores stay private.

use std::ffi::{c_int, c_void};
use std::fs::{self, File};
use std::io;
use std::os::unix::io::AsRawFd;

use cases::fail;

const PAGE: usize = 4096;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_SHARED: c_int = 1;
const MAP_PRIVATE: c_int = 2;
const MAP_FAILED: *mut c_void = !0 as *mut c_void;
const EACCES: i32 = 13;
const PATH: &str = "/tmp/map_readonly";

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
}

fn map(file: &File, prot: c_int, flags: c_int) -> Result<*mut c_void, io::Error> {
    // SAFETY: a fresh mapping the kernel places; nothing else refers to it.
    let addr = unsafe { mmap(std::ptr::null_mut(), PAGE, prot, flags, file.as_raw_fd(), 0) };
    if addr == MAP_FAILED {
        Err(io::Error::last_os_error())
    } else {
        Ok(addr)
    }
}

fn expect_eacces(what: &str, result: Result<(), io::Error>) {
    match result {
        Err(err) if err.raw_os_error() == Some(EACCES) => {}
        Err(err) => fail(format!("{what}: failed with {err}, expected EACCES")),
        Ok(()) => fail(format!("{what}: succeeded, expected EACCES")),
    }
}

fn main() {
    let original = vec![b'r'; PAGE];
    if let Err(err) = fs::write(PATH, &original) {
        fail(format!("cannot write {PATH}: {err}"));
    }
    let file = File::open(PATH).unwrap_or_else(|err| fail(format!("cannot open {PATH}: {err}")));

    expect_eacces(
        "mmap(MAP_SHARED, PROT_WRITE) of a read-only descriptor",
        map(&file, PROT_READ | PROT_WRITE, MAP_SHARED).map(drop),
    );

    let shared = map(&file, PROT_READ, MAP_SHARED)
        .unwrap_or_else(|err| fail(format!("read-only shared mmap failed: {err}")));
    // SAFETY: `shared` is a one-page mapping this process owns.
    let raised = unsafe { mprotect(shared, PAGE, PROT_READ | PROT_WRITE) };
    expect_eacces(
        "mprotect(PROT_WRITE) of a shared mapping of a read-only descriptor",
        if raised == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        },
    );

    let private = map(&file, PROT_READ, MAP_PRIVATE)
        .unwrap_or_else(|err| fail(format!("read-only private mmap failed: {err}")));
    // SAFETY: `private` is a one-page mapping this process owns.
    if unsafe { mprotect(private, PAGE, PROT_READ | PROT_WRITE) } != 0 {
        fail(format!(
            "mprotect(PROT_WRITE) of a private mapping failed: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: the page is now readable and writable and private to us.
    unsafe { private.cast::<u8>().write(b'w') };

    match fs::read(PATH) {
        Ok(contents) if contents == original => {}
        Ok(_) => fail("the file changed through a mapping of a read-only descriptor"),
        Err(err) => fail(format!("cannot read {PATH} back: {err}")),
    }
}
