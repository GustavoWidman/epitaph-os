//! TCP urgent pointers delimit normal reads and signal priority readiness.
use cases::net::{get_int, poll_one, raw, recv, send, set_int, SOL_SOCKET};
use std::{
    net::{TcpListener, TcpStream},
    os::fd::AsRawFd,
};
fn check(inline: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tx = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    tx.set_nodelay(true).unwrap();
    let rx = listener.accept().unwrap().0;
    let at_mark = || {
        let mut mark = -1i32;
        // SAFETY: SIOCATMARK writes one integer.
        assert_eq!(unsafe { raw::ioctl(rx.as_raw_fd(), 0x8905, &mut mark) }, 0);
        mark
    };
    set_int(&rx, SOL_SOCKET, 10, inline.into()).unwrap();
    assert_eq!(get_int(&rx, SOL_SOCKET, 10).unwrap(), i32::from(inline));
    assert_eq!(send(&tx, b"ab", 0).unwrap(), 2);
    assert_eq!(send(&tx, b"c!", 1).unwrap(), 2);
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
fn main() {
    check(false);
    check(true);
}
