//! Queries on anonymous files, ordinary files and removed directories.

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EISDIR, ENOENT, EOPNOTSUPP};
use std::fs::{self, File};
use std::io::{Seek, SeekFrom};
use std::os::fd::AsRawFd;

fn magic(fd: u64, expected: u64) {
    let mut stat = [0u64; 15];
    must(
        call(Sys::fstatfs, [fd, stat.as_mut_ptr() as u64]),
        "fstatfs",
    );
    expect(stat[0], expected, "filesystem magic");
    let range = [0u64; 2];
    let mut counts = [1u64; 5];
    must(
        call(
            Sys::cachestat,
            [fd, range.as_ptr() as u64, counts.as_mut_ptr() as u64, 0],
        ),
        "descriptor cache",
    );
    expect(counts, [0; 5], "no cached pages");
}

fn main() {
    let mut pipe = [0i32; 2];
    must(call(Sys::pipe2, [pipe.as_mut_ptr() as u64, 0]), "pipe");
    magic(pipe[0] as u64, 0x50495045);
    magic(must(call(Sys::socket, [1, 1, 0]), "socket"), 0x534f434b);
    magic(must(call(Sys::epoll_create1, [0]), "epoll"), 0x09041934);
    magic(must(call(Sys::eventfd2, [0, 0]), "eventfd"), 0x09041934);
    magic(must(call(Sys::inotify_init1, [0]), "inotify"), 0x09041934);
    magic(
        must(
            call(Sys::memfd_create, [c"test".as_ptr() as u64, 0]),
            "memfd",
        ),
        0x01021994,
    );
    let maps = must(File::open("/proc/self/maps"), "maps");
    let range = [0u64; 2];
    let mut counts = [1u64; 5];
    must(
        call(
            Sys::cachestat,
            [
                maps.as_raw_fd() as u64,
                range.as_ptr() as u64,
                counts.as_mut_ptr() as u64,
                0,
            ],
        ),
        "maps cache",
    );
    expect(counts, [0; 5], "no cached pages");
    let path = "/tmp/file-queries";
    must(fs::create_dir(path), "mkdir");
    let dir = must(File::open(path), "open");
    let d = dir.as_raw_fd() as u64;
    must(fs::remove_dir(path), "rmdir");
    let mut buf = [0u64; 32];
    expect(
        call(Sys::getdents64, [d, buf.as_mut_ptr() as u64, 256]),
        Err(ENOENT),
        "removed directory",
    );
    must(fs::write(path, b"hello"), "create");
    let mut file = must(File::options().read(true).write(true).open(path), "open");
    let fd = file.as_raw_fd() as u64;
    expect(
        call(Sys::copy_file_range, [d, 0, fd, 0, 1, 0]),
        Err(EISDIR),
        "from directory",
    );
    expect(
        call(Sys::copy_file_range, [fd, 0, d, 0, 1, 0]),
        Err(EISDIR),
        "to directory",
    );
    for pos in [1, 7] {
        must(file.seek(SeekFrom::Start(pos)), "seek");
        let mut bytes = 0i32;
        must(
            call(Sys::ioctl, [fd, 0x541b, &raw mut bytes as u64]),
            "FIONREAD",
        );
        expect(bytes, 5 - pos as i32, "bytes remaining");
    }
    let clone = [fd, 0, 1, 0];
    expect(
        call(Sys::ioctl, [fd, 0x40049409, fd]),
        Err(EOPNOTSUPP),
        "clone",
    );
    expect(
        call(Sys::ioctl, [fd, 0x4020940d, clone.as_ptr() as u64]),
        Err(EOPNOTSUPP),
        "clone range",
    );
    expect(
        call(Sys::ioctl, [fd, 0xc020660b, buf.as_mut_ptr() as u64]),
        Err(EOPNOTSUPP),
        "fiemap on tmpfs",
    );
    must(
        call(
            Sys::statx,
            [
                fd,
                c"".as_ptr() as u64,
                0x1000,
                0x2800,
                buf.as_mut_ptr() as u64,
            ],
        ),
        "statx",
    );
    expect(buf[0] & 0x2800, 0x800, "birth time without DIO");
    expect(buf[7] & 0x74, 0x70, "attributes");
    expect(buf[10] > 0, true, "creation time");
    must(fs::remove_file(path), "unlink");
}
