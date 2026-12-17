//! The limits on the size of a pipe, and on the pages the pipes of a user
//! have, which hold for programs without privilege.

use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd};

use cases::identity::{become_user, expect, isolated, must};
use cases::raw::{call, Sys, EINVAL, EPERM};

fn main() {
    let limit = must(
        fs::read_to_string("/proc/sys/fs/pipe-max-size"),
        "read the pipe size limit",
    );
    expect(limit.trim(), "1048576", "default pipe size limit");
    let path = "/proc/sys/fs/pipe-max-size";
    for (asked, size) in [("0", 4096u32), ("2147483648", 1 << 31), ("4097", 8192)] {
        must(fs::write(path, asked), "set pipe maximum");
        assert_eq!(
            must(fs::read_to_string(path), "pipe maximum").trim(),
            size.to_string()
        );
    }
    for bad in ["-1", "2147483649"] {
        assert_eq!(
            fs::write(path, bad).unwrap_err().raw_os_error(),
            Some(EINVAL)
        );
    }
    isolated(|| {
        become_user(1000, 1000, &[]);
        let (read, _) = cases::sys::pipe_pair();
        let size = |cmd, bytes| call(Sys::fcntl, [read as u64, cmd, bytes]);
        expect(size(1032, 0), Ok(8192), "initial unprivileged capacity");
        expect(size(1031, 8193), Err(EPERM), "growing above the limit");
    });
    must(fs::write(path, limit), "restore pipe maximum");
    user_pages();
}

/// What `/proc/sys/fs/pipe-user-pages-*` do.
fn user_pages() {
    const SOFT: &str = "/proc/sys/fs/pipe-user-pages-soft";
    const HARD: &str = "/proc/sys/fs/pipe-user-pages-hard";
    const SET_SIZE: u64 = 1031;
    const GET_SIZE: u64 = 1032;
    const ENFILE: i32 = 23;
    const PAGE: u64 = 4096;
    let old = [SOFT, HARD].map(|path| must(fs::read_to_string(path), path));
    expect(old[0].trim(), "16384", "pages before pipes get small");
    expect(old[1].trim(), "0", "pages at all");
    must(fs::write(SOFT, "40"), SOFT);
    must(fs::write(HARD, "35"), HARD);
    let size = |pipe: &File, request, bytes| {
        let fd = pipe.as_raw_fd() as u64;
        call(Sys::fcntl, [fd, request, bytes])
    };
    let pages = |pipe: &File| size(pipe, GET_SIZE, 0).map(|bytes| bytes / PAGE);
    isolated(|| {
        become_user(2005, 2005, &[]);
        let pipe = || pipe_files().map(|(read, _)| read);
        let first = must(pipe(), "a pipe");
        let second = must(pipe(), "another");
        expect([&first, &second].map(pages), [Ok(16); 2], "those that fit");
        let third = must(pipe(), "a third");
        expect(pages(&third), Ok(2), "one past the soft limit");
        expect(pipe().err(), Some(ENFILE), "one past the hard limit");
        expect(size(&third, SET_SIZE, 16 * PAGE), Err(EPERM), "growing it");
        expect(pages(&third), Ok(2), "what that left");
        expect(size(&first, SET_SIZE, PAGE), Ok(PAGE), "making one small");
        expect(size(&third, SET_SIZE, 16 * PAGE), Ok(16 * PAGE), "again");
        drop(second);
        let new = must(pipe(), "a new one");
        expect(pages(&new), Ok(16), "in the room of one that is closed");
    });
    let all: Vec<_> = (0..4).map(|_| must(pipe_files(), "root's pipe")).collect();
    let full = all.iter().all(|(read, _)| pages(read) == Ok(16));
    expect(full, true, "pipes of root");
    for (path, old) in [SOFT, HARD].into_iter().zip(old) {
        must(fs::write(path, old.trim()), path);
    }
}

/// The two ends of a new pipe, or why there is none.
fn pipe_files() -> Result<(File, File), i32> {
    let mut fds = [0i32; 2];
    call(Sys::pipe2, [fds.as_mut_ptr() as u64, 0])?;
    // SAFETY: the descriptors are new and nobody else has them.
    let [read, write] = fds.map(|fd| unsafe { File::from_raw_fd(fd) });
    Ok((read, write))
}
