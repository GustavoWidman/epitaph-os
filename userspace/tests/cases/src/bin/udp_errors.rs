//! The error queue identifies the original UDP message, including on an
//! unconnected socket.
use cases::net::{poll_one, raw, set_int, Iovec, MsgHdr};
use std::{net::UdpSocket, os::fd::AsRawFd};
fn main() {
    for (local, level, kind, reason) in [
        ("127.0.0.1:0", 0, 11, [2, 3, 3]),
        ("[::1]:0", 41, 25, [3, 1, 4]),
    ] {
        let fd = UdpSocket::bind(local).unwrap();
        let closed = UdpSocket::bind(local).unwrap().local_addr().unwrap();
        set_int(&fd, level, kind, 1).unwrap();
        fd.send_to(b"echo", closed).unwrap();
        assert_eq!(poll_one(&fd, 8, 1500).unwrap(), 8);
        let mut data = [0u8; 64];
        let mut cmsg = [0u64; 16];
        let mut vec = Iovec {
            base: data.as_mut_ptr().cast(),
            len: data.len(),
        };
        let mut hdr = MsgHdr::new(&mut vec, None);
        hdr.control = cmsg.as_mut_ptr().cast();
        hdr.controllen = 128;
        // SAFETY: the data and control buffers have the indicated sizes.
        assert_eq!(unsafe { raw::recvmsg(fd.as_raw_fd(), &mut hdr, 0x2000) }, 4);
        assert_eq!(&data[..4], b"echo");
        assert_eq!(cmsg[1], (kind as u64) << 32 | level as u64);
        assert_eq!(cmsg[2] as u32, 111);
        assert_eq!(cmsg[2].to_ne_bytes()[4..7], reason);
        assert_eq!(poll_one(&fd, 8, 0).unwrap(), 0);
        assert!(fd.take_error().unwrap().is_none());
    }
}
