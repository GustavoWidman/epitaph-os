//! Transfer file bytes through a stream into a pipe and back.

use cases::net::*;
use cases::sys;
use cases::unix::*;
use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::null_mut;

extern "C" {
    fn sendfile(out: i32, input: i32, offset: *mut i64, count: usize) -> isize;
    fn splice(
        input: i32,
        from: *mut i64,
        out: i32,
        to: *mut i64,
        count: usize,
        flags: u32,
    ) -> isize;
}

fn main() {
    let path = "/tmp/unix-transfer";
    fs::write(path, b"abcdef").unwrap();
    for _ in 0..10 {
        let file = File::open(path).unwrap();
        let [a, b] = pair(SOCK_STREAM);
        let (read, write) = sys::pipe_pair();
        // SAFETY: the pipe returned two new descriptors.
        let (read, write) = unsafe { (OwnedFd::from_raw_fd(read), OwnedFd::from_raw_fd(write)) };
        // SAFETY: null offsets use the files' own positions.
        unsafe {
            assert_eq!(sendfile(a.as_raw_fd(), file.as_raw_fd(), null_mut(), 6), 6);
            assert_eq!(
                splice(
                    b.as_raw_fd(),
                    null_mut(),
                    write.as_raw_fd(),
                    null_mut(),
                    6,
                    0
                ),
                6
            );
            assert_eq!(
                splice(
                    read.as_raw_fd(),
                    null_mut(),
                    b.as_raw_fd(),
                    null_mut(),
                    6,
                    0
                ),
                6
            );
        }
        let mut result = [0; 6];
        assert_eq!(recv(&a, &mut result, MSG_DONTWAIT).unwrap(), 6);
        assert_eq!(&result, b"abcdef");
    }
    fs::remove_file(path).unwrap();
}
