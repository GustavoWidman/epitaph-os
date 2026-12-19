//! Family-only bind, binary abstract names, and the names in /proc/net/unix.

use cases::net::*;
use cases::unix::*;
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

fn main() {
    path_lookup();
    for _ in 0..10 {
        for kind in KINDS {
            let end = socket(AF_UNIX, kind).unwrap();
            for (option, value) in [
                (SO_DOMAIN, AF_UNIX),
                (SO_TYPE, kind),
                (SO_PROTOCOL, 0),
                (SO_ACCEPTCONN, 0),
            ] {
                assert_eq!(get_int(&end, SOL_SOCKET, option).unwrap(), value);
            }
            bind_raw(&end, &(AF_UNIX as u16)).unwrap();
            let mut name = [0xffu8; 9];
            let mut length = name.len() as u32;
            // SAFETY: name has room for length bytes.
            let status =
                unsafe { raw::getsockname(end.as_raw_fd(), name.as_mut_ptr().cast(), &mut length) };
            assert_eq!(status, 0);
            assert_eq!(length, 8);
            assert_eq!(name[..3], [1, 0, 0]);
            assert!(name[3..8].iter().all(u8::is_ascii_hexdigit));
            assert_eq!(name[8], 0xff);
        }
        let short = SocketAddr::from_abstract_name(b"unix-binary").unwrap();
        let long = SocketAddr::from_abstract_name(b"unix-binary\0x\0").unwrap();
        let a = UnixDatagram::bind_addr(&short).unwrap();
        let b = UnixDatagram::bind_addr(&long).unwrap();
        a.connect_addr(&long).unwrap();
        assert_eq!(
            a.peer_addr().unwrap().as_abstract_name(),
            long.as_abstract_name()
        );
        let table = std::fs::read_to_string("/proc/net/unix").unwrap();
        assert!(table.lines().any(|line| line.ends_with(" @unix-binary@x@")));
        b.send_to_addr(b"x", &short).unwrap();
        assert_eq!(recv(&a, &mut [0], MSG_DONTWAIT).unwrap(), 1);
    }
}

fn path_lookup() {
    let path = "/tmp/unix-address-lookup";
    let tx = UnixDatagram::unbound().unwrap();
    let first = UnixDatagram::bind(path).unwrap();
    let mut address = [0x5au8; 110];
    address[..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    address[2..2 + path.len()].copy_from_slice(path.as_bytes());
    address[2 + path.len()] = 0;
    assert_eq!(send_to_raw(&tx, b"1", &address).unwrap(), 1);
    std::fs::remove_file(path).unwrap();
    let second = UnixDatagram::bind(path).unwrap();
    assert_eq!(send_to_raw(&tx, b"2", &address).unwrap(), 1);
    std::fs::remove_file(path).unwrap();
    for (rx, byte) in [(first, b'1'), (second, b'2')] {
        let mut buf = [0];
        assert_eq!(recv(&rx, &mut buf, MSG_DONTWAIT).unwrap(), 1);
        assert_eq!(buf, [byte]);
    }
}
