//! The owner and network namespace of a socket, and multicast MACs
//! held by a link independently of its sockets.
use cases::{
    net::{ioctl_ifreq, raw, socket, IfReq, AF_INET, SOCK_DGRAM},
    networks::Machine,
};
use std::{
    fs,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
};
fn main() {
    let a = Machine::new();
    let b = Machine::new();
    a.join("wire", &b, "wire");
    let fd = a.on(|| socket(AF_INET, SOCK_DGRAM).unwrap());
    for (set, get) in [(0x8901, 0x8904), (0x8902, 0x8903)] {
        let mut owner = std::process::id() as i32;
        // SAFETY: the owner ioctls take a pointer to a live integer.
        assert_eq!(unsafe { raw::ioctl(fd.as_raw_fd(), set, &mut owner) }, 0);
        owner = 0;
        // SAFETY: the getter writes one integer.
        assert_eq!(unsafe { raw::ioctl(fd.as_raw_fd(), get, &mut owner) }, 0);
        assert_eq!(owner, std::process::id() as i32);
    }
    // SAFETY: SIOCGSKNS takes no pointer argument.
    let ns = unsafe { raw::ioctl(fd.as_raw_fd(), 0x894c, 0) };
    assert!(ns >= 0);
    // SAFETY: the successful ioctl returns a new descriptor.
    let ns = unsafe { OwnedFd::from_raw_fd(ns) };
    let inode = |fd| fs::metadata(format!("/proc/self/fd/{fd}")).unwrap().ino();
    assert_eq!(inode(ns.as_raw_fd() as u32), inode(a.fd()));
    let mut req = IfReq::named("wire");
    req.data[2..8].copy_from_slice(&[1, 0, 94, 0, 11, 22]);
    let joined = || {
        a.on(|| {
            fs::read_to_string("/proc/net/dev_mcast")
                .unwrap()
                .contains("01005e000b16")
        })
    };
    assert!(!joined());
    for _ in 0..2 {
        ioctl_ifreq(&fd, 0x8931, &mut req).unwrap();
    }
    assert!(joined());
    ioctl_ifreq(&fd, 0x8932, &mut req).unwrap();
    assert!(!joined());
    assert_eq!(
        ioctl_ifreq(&fd, 0x8932, &mut req)
            .unwrap_err()
            .raw_os_error(),
        Some(2)
    );
}
