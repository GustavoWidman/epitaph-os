//! A system call that writes into a bad user buffer fails with `EFAULT`,
//! and one that runs into an unmapped page part way reports the bytes it
//! wrote before it, as Linux does: `read` into a buffer whose second page
//! is unmapped returns the first page and moves the file offset by as
//! much. A `PROT_NONE` page is as bad as an unmapped one, and `write` from
//! a bad buffer fails too, except to `/dev/null`, which never reads it.

use std::ffi::{c_int, c_void};
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::os::unix::io::AsRawFd;

use cases::{fail, sys};

const PAGE: usize = 4096;
const PROT_NONE: c_int = 0;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const MAP_PRIVATE: c_int = 2;
const MAP_ANONYMOUS: c_int = 0x20;
const MAP_FAILED: *mut c_void = !0 as *mut c_void;
const EFAULT: i32 = 14;
const PATH: &str = "/tmp/user_access";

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
    fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
}

fn main() {
    let data: Vec<u8> = (0..4 * PAGE).map(|i| (i * 7 + 3) as u8).collect();
    fs::write(PATH, &data).unwrap_or_else(|err| fail(format!("writing {PATH}: {err}")));
    let mut file = File::open(PATH).unwrap_or_else(|err| fail(format!("opening {PATH}: {err}")));
    let fd = file.as_raw_fd();

    // SAFETY: a fresh mapping the kernel places; nothing else refers to it.
    let base = unsafe {
        mmap(
            std::ptr::null_mut(),
            3 * PAGE,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if base == MAP_FAILED {
        fail("mmap failed");
    }
    let base = base.cast::<u8>();
    // SAFETY: the second page lies inside the mapping; unmapping it leaves
    // a hole between the first and the third.
    let hole = unsafe { base.add(PAGE) };
    if unsafe { munmap(hole.cast(), PAGE) } != 0 {
        fail("munmap failed");
    }

    // SAFETY: the kernel checks the buffer; nothing in Rust refers to it.
    let read = unsafe { sys::read(fd, hole.cast(), PAGE) };
    if read != -1 || sys::errno() != EFAULT {
        fail(format!(
            "read into an unmapped page returned {read}, errno {}",
            sys::errno()
        ));
    }
    let offset = file.stream_position().unwrap();
    if offset != 0 {
        fail(format!("a failed read moved the offset to {offset}"));
    }

    // SAFETY: as above.
    let read = unsafe { sys::read(fd, base.cast(), 2 * PAGE) };
    if read != PAGE as isize {
        fail(format!(
            "read of two pages into a buffer whose second page is unmapped returned {read}, errno {}",
            sys::errno()
        ));
    }
    // SAFETY: the first page is mapped and the read filled it.
    let got = unsafe { std::slice::from_raw_parts(base, PAGE) };
    if got != &data[..PAGE] {
        fail("the partial read put the wrong bytes in the buffer");
    }
    let offset = file.stream_position().unwrap();
    if offset != PAGE as u64 {
        fail(format!(
            "a partial read of {PAGE} bytes moved the offset to {offset}"
        ));
    }

    // SAFETY: 128 bytes before the hole lie in the first page.
    let near_hole = unsafe { hole.sub(128) };
    file.seek(SeekFrom::Start(0)).unwrap();
    // SAFETY: as above; the hole starts 128 bytes past `near_hole`.
    let read = unsafe { sys::read(fd, near_hole.cast(), PAGE) };
    if read != 128 {
        fail(format!(
            "read of a page into 128 bytes before a hole returned {read}"
        ));
    }

    // SAFETY: the third page is part of the mapping.
    let third = unsafe { base.add(2 * PAGE) };
    if unsafe { mprotect(third.cast(), PAGE, PROT_NONE) } != 0 {
        fail("mprotect failed");
    }
    // SAFETY: as above.
    let read = unsafe { sys::read(fd, third.cast(), 16) };
    if read != -1 || sys::errno() != EFAULT {
        fail(format!("read into a PROT_NONE page returned {read}"));
    }

    let (pipe_read, pipe_write) = sys::pipe_pair();
    // SAFETY: as above.
    let wrote = unsafe { sys::write(pipe_write, hole.cast(), 16) };
    if wrote != -1 || sys::errno() != EFAULT {
        fail(format!("write from an unmapped page returned {wrote}"));
    }
    let null = OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap_or_else(|err| fail(format!("opening /dev/null: {err}")));
    // SAFETY: as above.
    let wrote = unsafe { sys::write(null.as_raw_fd(), hole.cast(), 16) };
    if wrote != 16 {
        fail(format!(
            "write to /dev/null from an unmapped page returned {wrote}"
        ));
    }
    // SAFETY: closes descriptors this program owns.
    unsafe {
        sys::close(pipe_read);
        sys::close(pipe_write);
    }
    let _ = fs::remove_file(PATH);
}
