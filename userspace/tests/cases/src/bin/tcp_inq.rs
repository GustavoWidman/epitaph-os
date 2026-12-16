//! TCP_INQ counts bytes left behind a read, including a pending FIN.
use cases::net::{get_int, poll_one, raw, set_int, set_opt, Iovec, MsgHdr};
use std::{
    io::Write,
    net::{Shutdown, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
};

fn main() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut tx = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let rx = listener.accept().unwrap().0;
    assert_eq!(
        set_opt(&rx, 6, 1, &1u8).unwrap_err().raw_os_error(),
        Some(22)
    );
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(
        set_opt(&udp, 17, 1, &1u8).unwrap_err().raw_os_error(),
        Some(22)
    );
    assert_eq!(set_int(&rx, 6, 36, 2).unwrap_err().raw_os_error(), Some(22));
    set_int(&rx, 6, 36, 1).unwrap();
    assert_eq!(get_int(&rx, 6, 36).unwrap(), 1);
    tx.write_all(b"abcd").unwrap();
    tx.shutdown(Shutdown::Write).unwrap();
    assert_ne!(poll_one(&rx, 0x2000, 2000).unwrap() & 0x2000, 0);
    for (expected, left) in [(b"ab", 3), (b"cd", 1)] {
        let mut buf = [0u8; 2];
        let mut iov = Iovec {
            base: buf.as_mut_ptr().cast(),
            len: 2,
        };
        let mut control = [0u64; 3];
        let mut msg = MsgHdr::new(&mut iov, None);
        msg.control = control.as_mut_ptr().cast();
        msg.controllen = 24;
        // SAFETY: msg points at the writable buffers above.
        assert_eq!(unsafe { raw::recvmsg(rx.as_raw_fd(), &mut msg, 0) }, 2);
        assert_eq!(&buf, expected);
        assert_eq!(control, [20, 36 << 32 | 6, left]);
    }
}
