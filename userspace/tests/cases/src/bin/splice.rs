//! Pipe capacity with F_GETPIPE_SZ and F_SETPIPE_SZ, and the calls that
//! copy between descriptors in the kernel: splice, tee, sendfile and
//! copy_file_range.

use std::os::fd::AsRawFd;

use cases::ev::*;
use cases::{fail, sys};

const F_SETPIPE_SZ: i32 = 1031;
const F_GETPIPE_SZ: i32 = 1032;
const F_SETFL: i32 = 4;
const SPLICE_F_NONBLOCK: u32 = 2;
const EBUSY: i32 = 16;
const ESPIPE: i32 = 29;
const SEEK_CUR: i32 = 1;
const LEN: usize = 100_000;

extern "C" {
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn splice(
        fd_in: i32,
        off_in: *mut i64,
        fd_out: i32,
        off_out: *mut i64,
        len: usize,
        flags: u32,
    ) -> isize;
    fn tee(fd_in: i32, fd_out: i32, len: usize, flags: u32) -> isize;
    fn sendfile(out_fd: i32, in_fd: i32, offset: *mut i64, count: usize) -> isize;
    fn copy_file_range(
        fd_in: i32,
        off_in: *mut i64,
        fd_out: i32,
        off_out: *mut i64,
        len: usize,
        flags: u32,
    ) -> isize;
    fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
}

fn pattern() -> Vec<u8> {
    (0..LEN).map(|i| (i * 7 % 251) as u8).collect()
}

fn read_exact(fd: i32, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut done = 0;
    while done < len {
        let n = must(read_bytes(fd, &mut out[done..]), "read");
        if n == 0 {
            fail(format!("end of file after {done} of {len} bytes"));
        }
        done += n as usize;
    }
    out
}

fn main() {
    pipe_size();
    send_file();
    send_all_of_a_small_file();
    copy_range();
    splice_both_ways();
    tee_copies();
}

fn pipe_size() {
    let (r, w) = sys::pipe_pair();
    // SAFETY: plain calls.
    let size = |fd| unsafe { fcntl(fd, F_GETPIPE_SZ) } as isize;
    if size(r) != 65536 {
        fail(format!("a new pipe holds {}", size(r)));
    }
    // SAFETY: plain call.
    let set = |fd, len: i32| unsafe { fcntl(fd, F_SETPIPE_SZ, len) } as isize;
    if must(set(w, 10_000), "F_SETPIPE_SZ") != 16384 || size(r) != 16384 {
        fail("F_SETPIPE_SZ did not round 10000 up to 16384");
    }
    // SAFETY: plain call.
    must(unsafe { fcntl(w, F_SETFL, O_NONBLOCK) } as isize, "F_SETFL");
    let fill = vec![1u8; 16384];
    if must(write_bytes(w, &fill), "write") != 16384 {
        fail("a resized pipe took less than its size");
    }
    must_fail(write_bytes(w, b"x"), EAGAIN, "writing a full resized pipe");
    must_fail(set(w, 4096), EBUSY, "shrinking a pipe below what it holds");
    // SAFETY: closes descriptors this test owns.
    unsafe {
        close(r);
        close(w);
    }
    let file = std::fs::File::open("/proc/self/exe").unwrap_or_else(|err| fail(err));
    // SAFETY: plain call.
    must_fail(
        unsafe { fcntl(file.as_raw_fd(), F_GETPIPE_SZ) } as isize,
        EBADF,
        "F_GETPIPE_SZ on a file",
    );
}

fn source() -> std::fs::File {
    let _ = std::fs::remove_file("/tmp/splice-src");
    std::fs::write("/tmp/splice-src", pattern()).unwrap_or_else(|err| fail(err));
    std::fs::File::open("/tmp/splice-src").unwrap_or_else(|err| fail(err))
}

fn send_file() {
    let src = source();
    let (r, w) = sys::pipe_pair();
    let mut offset = 1000i64;
    // SAFETY: `offset` is a valid i64.
    let sent = must(
        unsafe { sendfile(w, src.as_raw_fd(), &mut offset, 50_000) },
        "sendfile",
    );
    if sent != 50_000 || offset != 51_000 {
        fail(format!(
            "sendfile sent {sent} and left the offset at {offset}"
        ));
    }
    // SAFETY: plain call.
    if unsafe { lseek(src.as_raw_fd(), 0, SEEK_CUR) } != 0 {
        fail("sendfile with an offset moved the file position");
    }
    if read_exact(r, 50_000) != pattern()[1000..51_000] {
        fail("sendfile into a pipe sent the wrong bytes");
    }
    let dst = std::fs::File::create("/tmp/splice-dst").unwrap_or_else(|err| fail(err));
    // SAFETY: plain call.
    let sent = must(
        unsafe {
            sendfile(
                dst.as_raw_fd(),
                src.as_raw_fd(),
                std::ptr::null_mut(),
                LEN * 2,
            )
        },
        "sendfile",
    );
    if sent != LEN as isize || std::fs::read("/tmp/splice-dst").ok() != Some(pattern()) {
        fail(format!("sendfile between files sent {sent}"));
    }
    // A file with no pages of its own, asked for far more than it holds,
    // as busybox cat asks.
    let proc = std::fs::File::open("/proc/meminfo").unwrap_or_else(|err| fail(err));
    let copy = std::fs::File::create("/tmp/splice-meminfo").unwrap_or_else(|err| fail(err));
    let mut total = 0;
    loop {
        // SAFETY: plain call.
        let sent = must(
            unsafe {
                sendfile(
                    copy.as_raw_fd(),
                    proc.as_raw_fd(),
                    std::ptr::null_mut(),
                    1 << 30,
                )
            },
            "sendfile from /proc/meminfo",
        );
        if sent == 0 {
            break;
        }
        total += sent;
    }
    let copied = std::fs::read("/tmp/splice-meminfo").unwrap_or_else(|err| fail(err));
    if total == 0 || copied.len() != total as usize || !copied.starts_with(b"MemTotal:") {
        fail(format!("sendfile of /proc/meminfo copied {total} bytes"));
    }
    // SAFETY: closes descriptors this test owns.
    unsafe {
        close(r);
        close(w);
    }
}

/// The count says how much may move, not how much there is to make room for.
fn send_all_of_a_small_file() {
    let version = std::fs::read("/proc/version").unwrap_or_else(|err| fail(err));
    let src = std::fs::File::open("/proc/version").unwrap_or_else(|err| fail(err));
    let dst = std::fs::File::create("/tmp/splice-dst").unwrap_or_else(|err| fail(err));
    let (from, to) = (src.as_raw_fd(), dst.as_raw_fd());
    // SAFETY: plain call.
    let sent = unsafe { sendfile(to, from, std::ptr::null_mut(), 0x7fff_f000) };
    must(sent, "sendfile of 2 GiB from /proc/version");
    if std::fs::read("/tmp/splice-dst").ok() != Some(version) {
        fail("sendfile from /proc/version sent something else");
    }
}

fn copy_range() {
    let src = source();
    let dst = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open("/tmp/splice-copy")
        .unwrap_or_else(|err| fail(err));
    let mut from = 10i64;
    // SAFETY: `from` is a valid i64.
    let copied = must(
        unsafe {
            copy_file_range(
                src.as_raw_fd(),
                &mut from,
                dst.as_raw_fd(),
                std::ptr::null_mut(),
                LEN,
                0,
            )
        },
        "copy_file_range",
    );
    if copied != (LEN - 10) as isize || from != LEN as i64 {
        fail(format!(
            "copy_file_range copied {copied} and left the offset at {from}"
        ));
    }
    if std::fs::read("/tmp/splice-copy").ok().as_deref() != Some(&pattern()[10..]) {
        fail("copy_file_range copied the wrong bytes");
    }
    let (mut a, mut b) = (0i64, 100i64);
    // SAFETY: the offsets are valid i64s.
    must_fail(
        unsafe { copy_file_range(dst.as_raw_fd(), &mut a, dst.as_raw_fd(), &mut b, 1000, 0) },
        EINVAL,
        "copy_file_range over overlapping ranges of one file",
    );
}

fn splice_both_ways() {
    let src = source();
    let (r, w) = sys::pipe_pair();
    let mut offset = 4096i64;
    // SAFETY: `offset` is a valid i64.
    let moved = must(
        unsafe {
            splice(
                src.as_raw_fd(),
                &mut offset,
                w,
                std::ptr::null_mut(),
                8192,
                0,
            )
        },
        "splice into a pipe",
    );
    if moved != 8192 || offset != 4096 + 8192 {
        fail(format!(
            "splice moved {moved} and left the offset at {offset}"
        ));
    }
    let out = std::fs::File::create("/tmp/splice-out").unwrap_or_else(|err| fail(err));
    let mut at = 0i64;
    // SAFETY: `at` is a valid i64.
    let moved = must(
        unsafe {
            splice(
                r,
                std::ptr::null_mut(),
                out.as_raw_fd(),
                &mut at,
                100_000,
                0,
            )
        },
        "splice out of a pipe",
    );
    if moved != 8192
        || std::fs::read("/tmp/splice-out").ok().as_deref() != Some(&pattern()[4096..12288])
    {
        fail(format!("splice out of a pipe moved {moved} bytes"));
    }
    let mut zero = 0i64;
    // SAFETY: plain calls.
    unsafe {
        must_fail(
            splice(r, &mut zero, out.as_raw_fd(), std::ptr::null_mut(), 1, 0),
            ESPIPE,
            "splice with an offset on a pipe",
        );
        must_fail(
            splice(
                src.as_raw_fd(),
                std::ptr::null_mut(),
                out.as_raw_fd(),
                std::ptr::null_mut(),
                1,
                0,
            ),
            EINVAL,
            "splice between two files",
        );
        must_fail(
            splice(
                r,
                std::ptr::null_mut(),
                out.as_raw_fd(),
                std::ptr::null_mut(),
                1,
                SPLICE_F_NONBLOCK,
            ),
            EAGAIN,
            "splice from an empty pipe with SPLICE_F_NONBLOCK",
        );
        close(w);
    }
    // SAFETY: plain call.
    let at_end = unsafe {
        splice(
            r,
            std::ptr::null_mut(),
            out.as_raw_fd(),
            std::ptr::null_mut(),
            1,
            0,
        )
    };
    if at_end != 0 {
        fail(format!("splice from a pipe with no writer gave {at_end}"));
    }
}

fn tee_copies() {
    let (ar, aw) = sys::pipe_pair();
    let (br, bw) = sys::pipe_pair();
    write_bytes(aw, b"tee data");
    // SAFETY: plain call.
    let copied = must(unsafe { tee(ar, bw, 100, 0) }, "tee");
    if copied != 8 || read_exact(br, 8) != b"tee data" || read_exact(ar, 8) != b"tee data" {
        fail(format!("tee copied {copied} bytes"));
    }
    // SAFETY: plain call.
    must_fail(
        unsafe { tee(ar, aw, 1, 0) },
        EINVAL,
        "tee onto its own pipe",
    );
}
