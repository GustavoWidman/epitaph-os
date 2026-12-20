//! sendmmsg on a stream sends nothing after a message it took only part of.
//! Otherwise the next message lands in the middle of that one, and a reader
//! that frames messages by their length loses its place: a D-Bus broker that
//! batches its writes depends on this.

use cases::net::*;
use cases::raw::{call, Sys};
use cases::unix::*;
use std::os::fd::AsRawFd;

const SO_SNDBUFFORCE: i32 = 32;

fn main() {
    let [a, b] = pair(SOCK_STREAM);
    // A send buffer larger than one call gathers, so that only the first
    // message decides where the call stops.
    set_int(&a, SOL_SOCKET, SO_SNDBUFFORCE, 8 << 20).expect("forcing the send buffer");
    let mut first: Vec<u8> = (0..(1 << 20) + 4096).map(|i| (i % 251) as u8).collect();
    let mut second = *b"second";
    let mut vectors = [
        Iovec {
            base: first.as_mut_ptr().cast(),
            len: first.len(),
        },
        Iovec {
            base: second.as_mut_ptr().cast(),
            len: second.len(),
        },
    ];
    let mut messages = vectors.each_mut().map(|vector| MMsgHdr {
        hdr: MsgHdr::new(vector, None),
        len: 0,
    });
    // The system call itself: musl's sendmmsg sends one message at a time.
    let args = [
        a.as_raw_fd() as u64,
        messages.as_mut_ptr() as u64,
        2,
        MSG_DONTWAIT as u64,
    ];
    let sent = call(Sys::sendmmsg, args).expect("sendmmsg") as usize;
    assert!(sent >= 1, "sendmmsg returned {sent}");
    let lengths = messages.map(|message| message.len as usize);
    let whole = [first.len(), second.len()];
    for index in 0..sent - 1 {
        assert_eq!(
            lengths[index], whole[index],
            "message {index} went in part, and a later one after it"
        );
    }

    let mut expected = first[..lengths[0]].to_vec();
    if sent == 2 {
        expected.extend_from_slice(&second[..lengths[1]]);
    }
    let mut stream = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match recv(&b, &mut buf, MSG_DONTWAIT) {
            Ok(0) => break,
            Ok(count) => stream.extend_from_slice(&buf[..count]),
            Err(err) if err.raw_os_error() == Some(EAGAIN) => break,
            Err(err) => panic!("recv: {err}"),
        }
    }
    assert_eq!(stream.len(), expected.len(), "bytes on the stream");
    assert!(stream == expected, "the stream holds the messages in order");
}
