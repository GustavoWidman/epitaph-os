//! `mremap` keeps a mapping's bytes when it shrinks it, grows it in place,
//! or moves it.

use std::ffi::{c_int, c_void};
use std::io;

use cases::fail;

const PAGE: usize = 4096;
const PROT_RW: c_int = 3;
const MAP_PRIVATE_ANONYMOUS: c_int = 0x22;
const MAP_FAILED: *mut c_void = !0 as *mut c_void;
const MREMAP_MAYMOVE: c_int = 1;

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    fn mremap(old: *mut c_void, old_len: usize, new_len: usize, flags: c_int, ...) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
}

fn check(addr: *mut c_void, what: &str) -> *mut u8 {
    if addr == MAP_FAILED {
        fail(format!("{what} failed: {}", io::Error::last_os_error()));
    }
    addr.cast()
}

/// Whether page `n` of `base` starts with `n` written as a byte.
fn holds(base: *mut u8, pages: usize) -> bool {
    // SAFETY: `base` maps at least `pages` pages.
    (0..pages).all(|page| unsafe { *base.add(page * PAGE) } == page as u8 + 1)
}

fn main() {
    // SAFETY: plain libc calls on mappings this test owns.
    unsafe {
        let base = check(
            mmap(
                std::ptr::null_mut(),
                4 * PAGE,
                PROT_RW,
                MAP_PRIVATE_ANONYMOUS,
                -1,
                0,
            ),
            "mmap",
        );
        for page in 0..4 {
            *base.add(page * PAGE) = page as u8 + 1;
        }
        let shrunk = check(
            mremap(base.cast(), 4 * PAGE, 2 * PAGE, 0),
            "shrinking mremap",
        );
        if shrunk != base || !holds(shrunk, 2) {
            fail("shrinking moved the mapping or lost its bytes");
        }

        // A guard mapping right after it forces the next growth to move.
        let guard = base.add(2 * PAGE);
        let fixed = 0x10;
        check(
            mmap(
                guard.cast(),
                PAGE,
                PROT_RW,
                MAP_PRIVATE_ANONYMOUS | fixed,
                -1,
                0,
            ),
            "guard mmap",
        );
        if mremap(base.cast(), 2 * PAGE, 64 * PAGE, 0) != MAP_FAILED {
            fail("growing in place over another mapping succeeded");
        }
        let moved = check(
            mremap(base.cast(), 2 * PAGE, 64 * PAGE, MREMAP_MAYMOVE),
            "moving mremap",
        );
        if moved == base || !holds(moved, 2) {
            fail("moving the mapping lost its bytes");
        }
        *moved.add(63 * PAGE) = 0xaa;
        if *moved.add(40 * PAGE) != 0 {
            fail("the grown part of a mapping is not zero");
        }
        munmap(moved.cast(), 64 * PAGE);
        munmap(guard.cast(), PAGE);
    }
}
