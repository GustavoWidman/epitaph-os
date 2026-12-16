//! Datagram receive timestamps, both encodings of the stamp ioctls,
//! and the software slot of SCM_TIMESTAMPING.
use cases::net::{get_opt, raw, set_int, Iovec, MsgHdr, SOL_SOCKET};
use std::{io, net::UdpSocket, os::fd::AsRawFd};

fn stamp(fd: &UdpSocket, cmd: u32) -> io::Result<[u64; 2]> {
    let mut time = [0u64; 2];
    // SAFETY: both time structures use a pair of 64-bit fields.
    if unsafe { raw::ioctl(fd.as_raw_fd(), cmd as i32, time.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(time)
}
fn main() {
    let fd = UdpSocket::bind("127.0.0.1:0").unwrap();
    let send = || fd.send_to(b"x", fd.local_addr().unwrap()).unwrap();
    let cmds = [0x8906, 0x8907, 0x80108906, 0x80108907];
    for cmd in cmds {
        assert_eq!(stamp(&fd, cmd).unwrap_err().raw_os_error(), Some(2));
    }
    send();
    fd.recv(&mut [0]).unwrap();
    let [us, ns, new_us, new_ns] = cmds.map(|cmd| stamp(&fd, cmd).unwrap());
    assert_eq!(us, new_us);
    assert_eq!(ns, new_ns);
    assert_eq!(us, [ns[0], ns[1] / 1000]);
    for name in [37, 65] {
        set_int(&fd, SOL_SOCKET, name, 24).unwrap();
        // Linux enables software receive timestamps from a work queue.
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(get_opt::<[i32; 2]>(&fd, SOL_SOCKET, name).unwrap(), [24, 0]);
        send();
        let mut data = [0u8; 1];
        let mut control = [0u64; 8];
        let mut vec = Iovec {
            base: data.as_mut_ptr().cast(),
            len: 1,
        };
        let mut hdr = MsgHdr::new(&mut vec, None);
        hdr.control = control.as_mut_ptr().cast();
        hdr.controllen = 64;
        // SAFETY: the two buffers are live through recvmsg.
        assert_eq!(unsafe { raw::recvmsg(fd.as_raw_fd(), &mut hdr, 0) }, 1);
        assert_eq!(hdr.controllen, 64);
        assert_eq!(control[..2], [64, (name as u64) << 32 | 1]);
        assert!(control[2] >= ns[0] && control[3] < 1_000_000_000);
        assert_eq!(control[4..], [0; 4]);
    }
}
