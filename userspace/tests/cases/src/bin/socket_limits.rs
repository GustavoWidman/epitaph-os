//! Each socket buffer limit applies to subsequent setsockopt calls.
//! Linux doubles the requested space after capping it, and takes no limit
//! below the smallest buffer. The defaults apply to the sockets made after
//! a change, but for those of TCP.
use std::fs;
use std::net::{TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;

use cases::net::{get_int, set_int, SOL_SOCKET, SO_RCVBUF, SO_SNDBUF};

const MOST: [(&str, i32, i32); 2] = [
    ("/proc/sys/net/core/rmem_max", SO_RCVBUF, 1 << 20),
    ("/proc/sys/net/core/wmem_max", SO_SNDBUF, 2 << 20),
];
const DEFAULT: [(&str, i32, i32); 2] = [
    ("/proc/sys/net/core/rmem_default", SO_RCVBUF, 300_000),
    ("/proc/sys/net/core/wmem_default", SO_SNDBUF, 400_000),
];

/// Changes `limits` for as long as `body` runs. No limit goes below the
/// smallest buffer, and other network namespaces only read them.
fn changed(limits: [(&str, i32, i32); 2], body: impl FnOnce()) {
    let old = limits.map(|(path, _, _)| fs::read_to_string(path).unwrap());
    for (path, _, limit) in limits {
        assert!(fs::write(path, "2000").is_err(), "{path}");
        fs::write(path, limit.to_string()).unwrap();
    }
    cases::identity::isolated(|| {
        use cases::namespaces::{unshare, CLONE_NEWNET};

        unshare(CLONE_NEWNET).unwrap();
        for (path, _, _) in limits {
            assert!(fs::write(path, "65536").is_err());
        }
    });
    for (path, _, limit) in limits {
        assert_eq!(fs::read_to_string(path).unwrap().trim(), limit.to_string());
    }
    body();
    for ((path, _, _), previous) in limits.into_iter().zip(old) {
        fs::write(path, previous).unwrap();
    }
}

fn buffer(socket: &impl AsRawFd, option: i32) -> i32 {
    get_int(socket, SOL_SOCKET, option).unwrap()
}

fn main() {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let before = DEFAULT.map(|(_, option, _)| buffer(&socket, option));
    changed(DEFAULT, || {
        let datagrams = UdpSocket::bind("0.0.0.0:0").unwrap();
        let local = UnixDatagram::unbound().unwrap();
        let stream = TcpListener::bind("127.0.0.1:0").unwrap();
        for ((path, option, limit), before) in DEFAULT.into_iter().zip(before) {
            assert_eq!(buffer(&datagrams, option), limit, "UDP with {path}");
            assert_eq!(buffer(&local, option), limit, "a Unix socket with {path}");
            assert_ne!(buffer(&stream, option), limit, "TCP with {path}");
            assert_eq!(buffer(&socket, option), before, "an older socket");
        }
    });
    changed(MOST, || {
        for (_, option, _) in MOST {
            set_int(&socket, SOL_SOCKET, option, 4 << 20).unwrap();
        }
    });
    for (_, option, limit) in MOST {
        assert_eq!(buffer(&socket, option), 2 * limit);
    }
}
