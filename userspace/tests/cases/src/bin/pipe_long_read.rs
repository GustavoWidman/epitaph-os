//! One read takes all that a pipe holds, however much that is, as far as there
//! is room for it.

use std::io::{pipe, Read, Write};
use std::os::fd::AsRawFd;
use std::thread;

use cases::identity::{expect, must};
use cases::raw::{call, Sys};

const F_SETPIPE_SZ: u64 = 1031;
const SIZE: usize = 1 << 20;

fn main() {
    let (mut reader, mut writer) = must(pipe(), "pipe");
    let resize = [writer.as_raw_fd() as u64, F_SETPIPE_SZ, SIZE as u64];
    must(call(Sys::fcntl, resize), "a pipe of 1 MiB");
    let data: Vec<u8> = (0..SIZE).map(|at| (at % 251) as u8).collect();
    let mut got = vec![0; SIZE + 1];
    for len in [65536, 65537, 70000, 200_000, SIZE] {
        must(writer.write_all(&data[..len]), "write");
        expect(must(reader.read(&mut got), "read"), len, "all of it");
        expect(got[..len] == data[..len], true, "the bytes of one read");
    }

    // What is left over is there for the next.
    must(writer.write_all(&data[..200_000]), "write");
    for range in [0..100_000, 100_000..200_000] {
        let part = &mut got[..100_000];
        expect(must(reader.read(part), "read"), 100_000, "half of it");
        expect(*part == data[range], true, "the bytes of one half");
    }

    // One that waits ends with the pipe.
    let waits = thread::spawn(move || must(reader.read(&mut got), "read at the end"));
    drop(writer);
    expect(waits.join().ok(), Some(0), "the end");
}
