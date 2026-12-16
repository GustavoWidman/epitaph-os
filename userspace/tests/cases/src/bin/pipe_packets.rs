//! A short read discards only the tail of the first packet.

use cases::ev::{read_bytes, write_bytes, O_NONBLOCK};
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EAGAIN};

const O_DIRECT: u64 = if cfg!(target_arch = "aarch64") {
    0o200000
} else {
    0o40000
};

fn main() {
    let mut ends = [0i32; 2];
    must(
        call(
            Sys::pipe2,
            [ends.as_mut_ptr() as u64, O_DIRECT | O_NONBLOCK as u64],
        ),
        "packet pipe",
    );
    let [reader, writer] = ends;
    expect(write_bytes(writer, b"first"), 5, "first packet");
    expect(write_bytes(writer, b"next"), 4, "second packet");
    let mut bytes = [0; 16];
    expect(read_bytes(reader, &mut bytes[..2]), 2, "short read");
    expect(&bytes[..2], &b"fi"[..], "first bytes");
    expect(read_bytes(reader, &mut bytes), 4, "next packet");
    expect(&bytes[..4], &b"next"[..], "next bytes");
    expect(
        call(Sys::read, [reader as u64, bytes.as_mut_ptr() as u64, 1]),
        Err(EAGAIN),
        "empty",
    );
}
