//! Pathname sockets, UDP ports, quiet rules and acquiring no_new_privs.
use cases::identity::{become_user, isolated};
use cases::landlock::{errno, restrict, Rules, NET_PORT};
use cases::raw::{call, Sys, EACCES, EBADF, EINVAL};
use std::net::UdpSocket;
use std::os::unix::net::UnixDatagram;

const RESOLVE_UNIX: u64 = 1 << 16;
const BIND_UDP: u64 = 4;
const SEND_UDP: u64 = 8;
const NO_NEW_PRIVS: u64 = 16;

fn main() {
    assert!(call(Sys::landlock_create_ruleset, [0, 0, 1]).unwrap() >= 11);
    let name = "/tmp/landlock-pathname";
    let _ = std::fs::remove_file(name);
    let receiver = UnixDatagram::bind(name).unwrap();
    isolated(|| {
        let sender = UnixDatagram::unbound().unwrap();
        Rules::files(RESOLVE_UNIX).enforce();
        assert_eq!(errno(sender.connect(name)), Err(EACCES));
        assert_eq!(errno(sender.send_to(b"x", name)), Err(EACCES));
    });
    isolated(|| {
        use cases::landlock::{add_beneath, open_path};
        use std::os::fd::AsRawFd;
        let rules = Rules::files(RESOLVE_UNIX);
        let allow = |name| {
            let file = open_path(name);
            add_beneath(rules.0.as_raw_fd(), file.as_raw_fd(), RESOLVE_UNIX).unwrap();
        };
        allow(name);
        rules.enforce();
        let sender = UnixDatagram::unbound().unwrap();
        sender.connect(name).unwrap();
        let local = "/tmp/landlock-local";
        let _ = std::fs::remove_file(local);
        let _server = UnixDatagram::bind(local).unwrap();
        assert_eq!(sender.send_to(b"a", local).unwrap(), 1);
        let inner = Rules::files(RESOLVE_UNIX);
        let file = open_path(local);
        add_beneath(inner.0.as_raw_fd(), file.as_raw_fd(), RESOLVE_UNIX).unwrap();
        inner.enforce();
        assert_eq!(sender.send_to(b"b", local).unwrap(), 1);
        assert_eq!(errno(sender.send_to(b"x", name)), Err(EACCES));
        std::fs::remove_file(local).unwrap();
    });
    drop(receiver);
    std::fs::remove_file(name).unwrap();

    let bind = || UdpSocket::bind("127.0.0.1:0");
    let target = bind().unwrap();
    let address = target.local_addr().unwrap();
    let other = bind().unwrap();
    let denied = other.local_addr().unwrap();
    isolated(|| {
        Rules::new(0, BIND_UDP, 0).enforce();
        assert_eq!(errno(bind()).err(), Some(EACCES));
        let fd = call(Sys::socket, [2, 2, 0]).unwrap();
        let mut addr = [0u8; 16];
        addr[..2].copy_from_slice(&2u16.to_ne_bytes());
        addr[2..4].copy_from_slice(&address.port().to_be_bytes());
        addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(
            call(Sys::connect, [fd, addr.as_ptr() as u64, 16]),
            Err(EACCES)
        );
    });
    isolated(|| {
        Rules::new(0, BIND_UDP | SEND_UDP, 0)
            .port(0, BIND_UDP)
            .port(address.port(), SEND_UDP)
            .enforce();
        let socket = bind().unwrap();
        socket.connect(address).unwrap();
        assert_eq!(errno(socket.send(b"x")), Ok(1));
        assert_eq!(errno(socket.connect(denied)), Err(EACCES));
        assert_eq!(errno(socket.send_to(b"x", denied)), Err(EACCES));
    });
    isolated(|| {
        become_user(1000, 1000, &[]);
        let get = || call(Sys::prctl, [39, 0, 0, 0, 0]);
        assert_eq!(get(), Ok(0));
        assert_eq!(restrict(-1, NO_NEW_PRIVS), Err(EBADF));
        assert_eq!(get(), Ok(0));
        let create = |quiet| {
            let attr = [0, BIND_UDP, 0, 0, quiet, 0];
            call(Sys::landlock_create_ruleset, [attr.as_ptr() as u64, 48, 0])
        };
        assert_eq!(create(SEND_UDP), Err(EINVAL));
        let fd = create(BIND_UDP).unwrap();
        let rule = [0u64, 0];
        assert_eq!(
            call(
                Sys::landlock_add_rule,
                [fd, NET_PORT, rule.as_ptr() as u64, 1]
            ),
            Ok(0)
        );
        assert_eq!(restrict(fd as i32, NO_NEW_PRIVS), Ok(0));
        assert_eq!(get(), Ok(1));
        assert_eq!(errno(bind()).err(), Some(EACCES));
    });
}
