//! Each socket buffer limit applies to subsequent setsockopt calls.
//! Linux doubles the requested space after capping it, and takes no limit
//! below the smallest buffer.
use std::fs;
use std::net::UdpSocket;

use cases::net::{get_int, set_int, SOL_SOCKET, SO_RCVBUF, SO_SNDBUF};

fn main() {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    let limits = [
        ("/proc/sys/net/core/rmem_max", SO_RCVBUF, 1 << 20),
        ("/proc/sys/net/core/wmem_max", SO_SNDBUF, 2 << 20),
    ];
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
    for (path, option, limit) in limits {
        assert_eq!(fs::read_to_string(path).unwrap().trim(), limit.to_string());
        set_int(&socket, SOL_SOCKET, option, 4 << 20).unwrap();
    }
    for ((path, option, limit), previous) in limits.into_iter().zip(old) {
        fs::write(path, previous).unwrap();
        assert_eq!(get_int(&socket, SOL_SOCKET, option).unwrap(), 2 * limit);
    }
}
