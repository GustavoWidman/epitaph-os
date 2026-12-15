//! `preadv` and `pwritev`: several buffers at once, at a place in the file
//! that is not its position.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EBADF, EINVAL, ESPIPE};
use cases::{fail, sys};

const PATH: &str = "/tmp/positioned_vectors";
/// More than the kernel copies at once.
const LONG: usize = 300_000;

/// `struct iovec`s of `buffers`.
fn vectors(buffers: &mut [&mut [u8]]) -> Vec<[u64; 2]> {
    let vector = |buffer: &mut &mut [u8]| [buffer.as_mut_ptr() as u64, buffer.len() as u64];
    buffers.iter_mut().map(vector).collect()
}

fn transfer(sys: Sys, fd: i32, buffers: &mut [&mut [u8]], offset: i64) -> Result<u64, i32> {
    let vectors = vectors(buffers);
    let args = [vectors.as_ptr() as u64, vectors.len() as u64, offset as u64];
    call(sys, [fd as u64, args[0], args[1], args[2]])
}

fn main() {
    let open = |options: &mut OpenOptions| {
        let file = options.open(PATH);
        file.unwrap_or_else(|err| fail(format!("{PATH}: {err}")))
    };
    let mut file = open(OpenOptions::new().read(true).write(true).create_new(true));
    let fd = file.as_raw_fd();
    must(
        file.seek(SeekFrom::Start(3)).map_err(|_| EINVAL),
        "lseek past the end",
    );

    let mut pieces = [b"one ".to_vec(), Vec::new(), b"two".to_vec()];
    let mut pieces = pieces.each_mut().map(|piece| &mut piece[..]);
    let written = transfer(Sys::pwritev, fd, &mut pieces, 5);
    expect(written, Ok(7), "pwritev");
    expect(
        fs::read(PATH).unwrap_or_default(),
        b"\0\0\0\0\0one two".to_vec(),
        "the file",
    );

    let (mut first, mut second) = ([b'.'; 5], [b'.'; 5]);
    let read = transfer(Sys::preadv, fd, &mut [&mut first, &mut second], 6);
    expect(read, Ok(6), "preadv up to the end");
    expect((&first, &second), (b"ne tw", b"o...."), "what it read");
    let read = transfer(Sys::preadv, fd, &mut [&mut first], 12);
    expect(read, Ok(0), "preadv at the end");
    expect(
        file.stream_position().ok(),
        Some(3),
        "the position of the file",
    );

    let mut long: Vec<u8> = (0..LONG).map(|at| (at % 251) as u8).collect();
    let (head, tail) = long.split_at_mut(LONG / 3);
    let written = transfer(Sys::pwritev, fd, &mut [head, tail], 1);
    expect(written, Ok(LONG as u64), "a long pwritev");
    let contents = fs::read(PATH).unwrap_or_default();
    if contents[0] != 0 || contents[1..] != long[..] {
        fail("a long pwritev left something else in the file");
    }

    let byte = &mut [0u8; 1][..];
    for sys in [Sys::preadv, Sys::pwritev] {
        let negative = transfer(sys, fd, &mut [&mut byte[..]], -1);
        expect(negative, Err(EINVAL), "a negative offset");
        let (read_end, write_end) = sys::pipe_pair();
        let pipe = if sys == Sys::preadv {
            read_end
        } else {
            write_end
        };
        let piped = transfer(sys, pipe, &mut [&mut byte[..]], 0);
        expect(piped, Err(ESPIPE), "a pipe, which has no places");
    }
    let only_read = open(OpenOptions::new().read(true));
    let written = transfer(Sys::pwritev, only_read.as_raw_fd(), &mut [byte], 0);
    expect(written, Err(EBADF), "pwritev to a file opened to read");
}
