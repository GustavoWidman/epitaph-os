//! `vmsplice`: memory into a pipe and out of one, what it moves when the
//! pipe has less room or fewer bytes, and when it waits.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::time::Duration;

use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE, PAGE};
use cases::raw::{call, Sys, EAGAIN, EBADF, EFAULT, EINVAL};
use cases::sys;

const NONBLOCK: u64 = 2;
/// What a pipe holds unless it is told otherwise.
const ROOM: usize = 65536;

fn pipe() -> (File, File) {
    let (read, write) = sys::pipe_pair();
    // SAFETY: both are new descriptors.
    unsafe { (File::from_raw_fd(read), File::from_raw_fd(write)) }
}

fn vmsplice(file: &File, vectors: &[(u64, u64)], flags: u64) -> Result<u64, i32> {
    let args = [
        file.as_raw_fd() as u64,
        vectors.as_ptr() as u64,
        vectors.len() as u64,
        flags,
    ];
    call(Sys::vmsplice, args)
}

fn main() {
    let (mut out, mut into) = pipe();
    let parts = [&b"through "[..], b"a pipe"];
    let vectors = parts.map(|part| (part.as_ptr() as u64, part.len() as u64));
    expect(vmsplice(&into, &vectors, 0), Ok(14), "into a pipe");
    let mut got = [0u8; 14];
    must(out.read_exact(&mut got), "read");
    expect(&got, b"through a pipe", "what it moved");

    must(into.write_all(b"and back"), "write");
    let (mut one, mut two) = ([0u8; 3], [0u8; 64]);
    let room = [
        (one.as_mut_ptr() as u64, one.len() as u64),
        (two.as_mut_ptr() as u64, two.len() as u64),
    ];
    expect(vmsplice(&out, &room, 0), Ok(8), "out of a pipe");
    expect(
        (&one, &two[..5]),
        (b"and", &b" back"[..]),
        "the bytes it took out",
    );

    expect(
        vmsplice(&out, &room, NONBLOCK),
        Err(EAGAIN),
        "an empty pipe",
    );
    // Whole pages, as Linux has a pipe hold so many pieces of pages.
    let long = Region::anonymous(2 * ROOM / PAGE, MAP_PRIVATE);
    let all = [(long.at as u64, 2 * ROOM as u64)];
    expect(
        vmsplice(&into, &all, 0),
        Ok(ROOM as u64),
        "more than it holds",
    );
    expect(vmsplice(&into, &all, NONBLOCK), Err(EAGAIN), "a full pipe");
    let child = sys::spawn(|| {
        std::thread::sleep(Duration::from_millis(30));
        let mut drained = vec![0u8; ROOM];
        out.read_exact(&mut drained).is_err() as i32
    });
    expect(vmsplice(&into, &vectors, 0), Ok(14), "once there is room");
    expect(sys::exit_code(sys::wait(child)), Some(0), "the reader");

    expect(
        vmsplice(&into, &[(8, 8)], 0),
        Err(EFAULT),
        "memory nobody has",
    );
    expect(
        vmsplice(&into, &vectors, 16),
        Err(EINVAL),
        "an unknown flag",
    );
    expect(vmsplice(&into, &[], 0), Ok(0), "nothing");
    let file = must(File::open("/proc/self/exe"), "open");
    expect(
        vmsplice(&file, &room, 0),
        Err(EBADF),
        "a file that is no pipe",
    );
    must(out.read_exact(&mut got), "read");
    drop(into);
    expect(
        vmsplice(&out, &room, 0),
        Ok(0),
        "a pipe whose writer is gone",
    );
}
