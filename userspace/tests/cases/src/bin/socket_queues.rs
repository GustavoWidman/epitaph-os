//! Peek cursors, queue ioctls and Unix stream SCM_INQ.
use cases::net::{
    get_int, raw, recv, set_int, socket_of, Iovec, MsgHdr, AF_INET, AF_INET6, SOCK_DGRAM,
    SOL_SOCKET,
};
use std::{
    io::Write,
    net::{TcpListener, TcpStream, UdpSocket},
    os::{fd::AsRawFd, unix::net::UnixStream},
};

const PEEK_OFF: i32 = 42;
fn queued(fd: &impl AsRawFd, cmd: i32) -> i32 {
    let mut count = -1i32;
    // SAFETY: these ioctls write an integer.
    assert_eq!(unsafe { raw::ioctl(fd.as_raw_fd(), cmd, &mut count) }, 0);
    count
}
fn cursor(fd: &impl AsRawFd) {
    let offset = || get_int(fd, SOL_SOCKET, PEEK_OFF).unwrap();
    assert_eq!(offset(), -1);
    set_int(fd, SOL_SOCKET, PEEK_OFF, 2).unwrap();
    for (expected, after) in [(b"cd", 4), (b"ef", 6)] {
        let mut buf = [0; 2];
        assert_eq!(recv(fd, &mut buf, 2).unwrap(), 2);
        assert_eq!(&buf, expected);
        assert_eq!(offset(), after);
    }
    let mut buf = [0; 4];
    assert_eq!(recv(fd, &mut buf, 0).unwrap(), 4);
    assert_eq!(&buf, b"abcd");
    assert_eq!(offset(), 2);
    assert_eq!(queued(fd, 0x541b), 2);
    assert_eq!(queued(fd, 0x5411), 0);
}
fn main() {
    for family in [AF_INET, AF_INET6] {
        assert_eq!(
            socket_of(family, SOCK_DGRAM, 263)
                .unwrap_err()
                .raw_os_error(),
            Some(22)
        );
    }
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    for name in [16, 34, 76] {
        assert_eq!(
            set_int(&udp, SOL_SOCKET, name, 1)
                .unwrap_err()
                .raw_os_error(),
            Some(95)
        );
    }
    for data in [&b"abcd"[..], b"ef"] {
        udp.send_to(data, udp.local_addr().unwrap()).unwrap();
    }
    cursor(&udp);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = listener.accept().unwrap().0;
    client.write_all(b"abcdef").unwrap();
    cursor(&server);
    assert_eq!(queued(&server, 0x894b), 0);

    let (mut tx, rx) = UnixStream::pair().unwrap();
    assert_eq!(queued(&rx, 0x8905), 0);
    set_int(&rx, SOL_SOCKET, 84, 1).unwrap();
    tx.write_all(b"abcdef").unwrap();
    let mut data = [0u8; 2];
    let mut control = [0u64; 3];
    let mut vector = Iovec {
        base: data.as_mut_ptr().cast(),
        len: data.len(),
    };
    let mut header = MsgHdr::new(&mut vector, None);
    header.control = control.as_mut_ptr().cast();
    header.controllen = 24;
    // SAFETY: data and control are live buffers of the indicated sizes.
    assert_eq!(unsafe { raw::recvmsg(rx.as_raw_fd(), &mut header, 0) }, 2);
    assert_eq!(header.controllen, 24);
    assert_eq!(control, [20, 84 << 32 | 1, 4]);
}
