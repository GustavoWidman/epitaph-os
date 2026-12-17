//! TCP urgent pointers delimit normal reads and signal priority readiness.
use cases::net::{
    get_int, poll_one, raw, recv, send, set_int, socket, AF_INET, SOCK_STREAM, SOL_SOCKET,
    SO_RCVBUF,
};
use cases::{
    raw::{call, Sys},
    signals,
};
use std::{
    net::{TcpListener, TcpStream},
    os::fd::AsRawFd,
};
const SIGURG: i32 = 23;
const F_SETOWN: u64 = 8;
const SIOCSPGRP: u64 = 0x8902;

fn check(inline: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tx = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    tx.set_nodelay(true).unwrap();
    let rx = listener.accept().unwrap().0;
    let owner = std::process::id() as i32;
    call(
        Sys::ioctl,
        [rx.as_raw_fd() as u64, SIOCSPGRP, &raw const owner as u64],
    )
    .unwrap();
    let at_mark = || {
        let mut mark = -1i32;
        // SAFETY: SIOCATMARK writes one integer.
        assert_eq!(unsafe { raw::ioctl(rx.as_raw_fd(), 0x8905, &mut mark) }, 0);
        mark
    };
    set_int(&rx, SOL_SOCKET, 10, inline.into()).unwrap();
    assert_eq!(get_int(&rx, SOL_SOCKET, 10).unwrap(), i32::from(inline));
    assert_eq!(send(&tx, b"ab", 0).unwrap(), 2);
    assert!(!signals::pending(SIGURG));
    assert_eq!(send(&tx, b"c!", 1).unwrap(), 2);
    assert_eq!(signals::take(SIGURG).code, 128);
    assert_eq!(send(&tx, b"def", 0).unwrap(), 3);
    assert_eq!(poll_one(&rx, 2, 2000).unwrap(), 2);
    assert_eq!(at_mark(), 0);
    let mut buf = [0; 16];
    let n = recv(&rx, &mut buf, 0x100).unwrap();
    assert_eq!(&buf[..n], b"abc");
    assert_eq!(at_mark(), 1);
    if inline {
        assert_eq!(recv(&rx, &mut buf, 1).unwrap_err().raw_os_error(), Some(22));
        assert_eq!(recv(&rx, &mut buf[..1], 0).unwrap(), 1);
        assert_eq!(buf[0], b'!');
    } else {
        for flag in [3, 1] {
            assert_eq!(recv(&rx, &mut buf, flag).unwrap(), 1);
            assert_eq!(buf[0], b'!');
            assert_eq!(at_mark(), 1);
        }
    }
    assert_eq!(poll_one(&rx, 2, 0).unwrap(), 0);
    assert_eq!(recv(&rx, &mut buf[..3], 0x100).unwrap(), 3);
    assert_eq!(&buf[..3], b"def");
    assert_eq!(at_mark(), 0);
}

// The first segment announces the last byte of a write that does not
// fit in the receive window. The mark arrives only after a normal read.
fn early_pointer() {
    use std::io::Read;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    set_int(&listener, SOL_SOCKET, SO_RCVBUF, 4096).unwrap();
    let tx = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut rx = listener.accept().unwrap().0;
    call(
        Sys::fcntl,
        [
            rx.as_raw_fd() as u64,
            F_SETOWN,
            u64::from(std::process::id()),
        ],
    )
    .unwrap();
    let error = |rx: &TcpStream| recv(rx, &mut [0], 1).unwrap_err().raw_os_error();
    assert_eq!(error(&rx), Some(22));
    let mut data = [42; 16384];
    data[16383] = b'!';
    assert_eq!(send(&tx, &data, 1).unwrap(), data.len());
    assert_eq!(poll_one(&rx, 3, 1000).unwrap(), 1);
    assert_eq!(signals::take(SIGURG).code, 128);
    assert_eq!(error(&rx), Some(11));
    set_int(&rx, SOL_SOCKET, 10, 1).unwrap();
    assert_eq!(error(&rx), Some(22));
    set_int(&rx, SOL_SOCKET, 10, 0).unwrap();
    rx.read_exact(&mut [0; 16383]).unwrap();
    assert_eq!(poll_one(&rx, 2, 2000).unwrap(), 2);
    let mut byte = [0];
    assert_eq!(recv(&rx, &mut byte, 1).unwrap(), 1);
    assert_eq!(byte, [b'!']);
    assert!(!signals::pending(SIGURG));
    assert_eq!(error(&rx), Some(22));
}

fn main() {
    signals::block(&[SIGURG]);
    let idle = socket(AF_INET, SOCK_STREAM).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    for inline in [0, 1] {
        set_int(&idle, SOL_SOCKET, 10, inline).unwrap();
        set_int(&listener, SOL_SOCKET, 10, inline).unwrap();
        assert_eq!(
            recv(&idle, &mut [0], 1).unwrap_err().raw_os_error(),
            Some(22)
        );
        assert_eq!(
            recv(&listener, &mut [0], 1).unwrap_err().raw_os_error(),
            Some(107)
        );
    }
    early_pointer();
    check(false);
    check(true);
}
