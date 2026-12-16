//! A socket cannot supply or accept a splice position.

use std::io::{pipe, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use cases::identity::{expect, must};
use cases::raw::{call, Sys, EINVAL};

const SPLICE_F_NONBLOCK: u64 = 2;

fn main() {
    let (reader, writer) = must(pipe(), "pipe");
    let (socket, mut peer) = must(UnixStream::pair(), "socketpair");
    let socket = socket.as_raw_fd() as u64;
    let mut offset = 0i64;
    let position = &raw mut offset as u64;
    let into_pipe = |at| {
        call(
            Sys::splice,
            [
                socket,
                at,
                writer.as_raw_fd() as u64,
                0,
                1,
                SPLICE_F_NONBLOCK,
            ],
        )
    };
    let out = |at| {
        call(
            Sys::splice,
            [
                reader.as_raw_fd() as u64,
                0,
                socket,
                at,
                1,
                SPLICE_F_NONBLOCK,
            ],
        )
    };
    must(peer.write_all(b"x"), "send");
    expect(into_pipe(position), Err(EINVAL), "socket input offset");
    expect(into_pipe(0), Ok(1), "socket to pipe");
    expect(out(position), Err(EINVAL), "socket output offset");
    expect(out(0), Ok(1), "pipe to socket");
    let mut byte = [0];
    must(peer.read_exact(&mut byte), "receive");
    expect(&byte, b"x", "round trip");
}
