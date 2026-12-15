//! `preadv`, `pwritev` and their successors with `RWF_*` flags: where each
//! reads and writes, what moves the file's position, and which flags fail
//! rather than wait.

use std::fs::{File, OpenOptions};
use std::io::{Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EAGAIN, EBADF, EINVAL, EOPNOTSUPP, ESPIPE};
use cases::{fail, sys};

const RWF_HIPRI: u64 = 0x1;
const RWF_DSYNC: u64 = 0x2;
const RWF_SYNC: u64 = 0x4;
const RWF_NOWAIT: u64 = 0x8;
const RWF_APPEND: u64 = 0x10;
const RWF_NOAPPEND: u64 = 0x20;
/// An offset that stands for the file's own position.
const HERE: i64 = -1;

const PATH: &str = "/tmp/rw_flags";

fn read(sys: Sys, fd: &impl AsRawFd, offset: i64, flags: u64) -> Result<String, i32> {
    let mut parts = [[0u8; 2], [0u8; 2]];
    let vectors = parts
        .each_mut()
        .map(|part| (part.as_mut_ptr() as u64, 2u64));
    let count = transfer(sys, fd, &vectors, offset, flags)?;
    Ok(String::from_utf8_lossy(&parts.concat()[..count as usize]).into_owned())
}

/// Writes `text` from two buffers.
fn write(sys: Sys, fd: &impl AsRawFd, text: &str, offset: i64, flags: u64) -> Result<u64, i32> {
    let (one, two) = text.as_bytes().split_at(text.len() / 2);
    let vectors = [one, two].map(|part| (part.as_ptr() as u64, part.len() as u64));
    transfer(sys, fd, &vectors, offset, flags)
}

fn transfer(
    sys: Sys,
    fd: &impl AsRawFd,
    vectors: &[(u64, u64); 2],
    offset: i64,
    flags: u64,
) -> Result<u64, i32> {
    let fd = fd.as_raw_fd() as u64;
    call(
        sys,
        [fd, vectors.as_ptr() as u64, 2, offset as u64, 0, flags],
    )
}

fn position(mut file: &File) -> u64 {
    file.stream_position().unwrap_or_else(|err| fail(err))
}

fn contents() -> String {
    std::fs::read_to_string(PATH).unwrap_or_else(|err| fail(err))
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (OwnedFd::from_raw_fd(read), OwnedFd::from_raw_fd(write)) }
}

fn offsets(file: &File) {
    expect(
        write(Sys::pwritev, file, "abcdefgh", 0, 0),
        Ok(8),
        "pwritev",
    );
    expect(position(file), 0, "the position after pwritev");
    let got = read(Sys::preadv, file, 2, 0);
    expect(got, Ok("cdef".into()), "preadv");
    let got = read(Sys::preadv2, file, 6, 0);
    expect(got, Ok("gh".into()), "preadv2 at the end");
    expect(position(file), 0, "the position after preadv2");
    let got = read(Sys::preadv2, file, HERE, 0);
    expect(got, Ok("abcd".into()), "preadv2 at the position");
    expect(position(file), 4, "the position it moved");
    expect(
        write(Sys::pwritev2, file, "EF", HERE, 0),
        Ok(2),
        "pwritev2 at the position",
    );
    expect(position(file), 6, "the position that moved");
    expect(contents(), "abcdEFgh".into(), "the file");

    expect(
        read(Sys::preadv, file, HERE, 0),
        Err(EINVAL),
        "preadv at -1",
    );
    expect(
        write(Sys::pwritev, file, "xx", HERE, 0),
        Err(EINVAL),
        "pwritev at -1",
    );
    expect(
        read(Sys::preadv2, file, -2, 0),
        Err(EINVAL),
        "preadv2 at -2",
    );
    expect(
        write(Sys::pwritev2, file, "xx", -2, 0),
        Err(EINVAL),
        "pwritev2 at -2",
    );
}

fn appending(file: &File) {
    let wrote = write(Sys::pwritev2, file, "ij", 1, RWF_APPEND);
    expect(wrote, Ok(2), "RWF_APPEND");
    expect(contents(), "abcdEFghij".into(), "the file appended to");
    expect(position(file), 6, "the position RWF_APPEND leaves");
    let wrote = write(Sys::pwritev2, file, "kl", HERE, RWF_APPEND);
    expect(wrote, Ok(2), "RWF_APPEND at the position");
    expect(position(file), 12, "the position it moves to the end");

    let mut options = OpenOptions::new();
    let appends = must(options.append(true).open(PATH), "open with O_APPEND");
    let wrote = write(Sys::pwritev2, &appends, "AB", 0, RWF_NOAPPEND);
    expect(wrote, Ok(2), "RWF_NOAPPEND");
    let wrote = write(Sys::pwritev2, &appends, "mn", 0, 0);
    expect(wrote, Ok(2), "pwritev2 with O_APPEND");
    expect(contents(), "ABcdEFghijklmn".into(), "what O_APPEND wrote");
    let both = write(Sys::pwritev2, file, "xx", 0, RWF_APPEND | RWF_NOAPPEND);
    expect(both, Err(EINVAL), "RWF_APPEND with RWF_NOAPPEND");
    for flag in [RWF_DSYNC, RWF_SYNC, RWF_HIPRI] {
        let wrote = write(Sys::pwritev2, file, "AB", 0, flag);
        expect(wrote, Ok(2), &format!("flag {flag:#x}"));
    }
}

fn refusals(file: &File) {
    for sys in [Sys::preadv2, Sys::pwritev2] {
        let unknown = transfer(sys, file, &[(0, 1); 2], 0, 1 << 30);
        expect(unknown, Err(EOPNOTSUPP), "a flag nobody knows");
        let nothing = transfer(sys, file, &[(0, 0); 2], 0, 1 << 30);
        expect(nothing, Ok(0), "the same flag with nothing to move");
    }
    let reads = must(File::open(PATH), "open");
    expect(
        write(Sys::pwritev2, &reads, "xx", 0, 0),
        Err(EBADF),
        "a file only read",
    );
    let nothing = call(Sys::write, [reads.as_raw_fd() as u64, 0, 0]);
    expect(nothing, Err(EBADF), "writing nothing to a file only read");
    let (out, into) = pipe();
    expect(
        read(Sys::preadv2, &out, 0, 0),
        Err(ESPIPE),
        "preadv2 of a pipe",
    );
    expect(
        write(Sys::pwritev, &into, "xx", 0, 0),
        Err(ESPIPE),
        "pwritev of a pipe",
    );
    let status = must(File::open("/proc/self/status"), "open");
    let got = read(Sys::preadv2, &status, 0, RWF_NOWAIT);
    expect(
        got,
        Err(EOPNOTSUPP),
        "RWF_NOWAIT on a file that may always wait",
    );
}

fn without_waiting() {
    let (out, into) = pipe();
    let got = read(Sys::preadv2, &out, HERE, RWF_NOWAIT);
    expect(got, Err(EAGAIN), "RWF_NOWAIT of an empty pipe");
    let wrote = write(Sys::pwritev2, &into, "pipe", HERE, RWF_NOWAIT);
    expect(wrote, Ok(4), "RWF_NOWAIT into a pipe");
    let got = read(Sys::preadv2, &out, HERE, RWF_NOWAIT);
    expect(got, Ok("pipe".into()), "RWF_NOWAIT of a pipe");
    let block = vec![0u8; 4096];
    let vectors = [(block.as_ptr() as u64, 4096); 2];
    let full =
        (0..100).find_map(|_| transfer(Sys::pwritev2, &into, &vectors, HERE, RWF_NOWAIT).err());
    expect(full, Some(EAGAIN), "RWF_NOWAIT into a full pipe");
    drop(into);

    let (mut one, other) = must(std::os::unix::net::UnixStream::pair(), "a socket pair");
    let got = read(Sys::preadv2, &other, HERE, RWF_NOWAIT);
    expect(got, Err(EAGAIN), "RWF_NOWAIT of an idle socket");
    must(one.write_all(b"sock"), "write");
    let got = read(Sys::preadv2, &other, HERE, RWF_NOWAIT);
    expect(got, Ok("sock".into()), "RWF_NOWAIT of a socket");
}

fn main() {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(true);
    let file = must(options.open(PATH), "open");
    offsets(&file);
    appending(&file);
    refusals(&file);
    without_waiting();
    let _ = std::fs::remove_file(PATH);
}
