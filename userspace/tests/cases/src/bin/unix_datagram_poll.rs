//! A connected sender loses writability when an unconnected receiver fills up.

use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLET, EPOLLOUT};
use cases::net::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

fn main() {
    let name = SocketAddr::from_abstract_name("full-queue").unwrap();
    for _ in 0..10 {
        let receiver = UnixDatagram::bind_addr(&name).unwrap();
        let sender = UnixDatagram::unbound().unwrap();
        sender.connect_addr(&name).unwrap();
        let mut count = 0;
        loop {
            let result = send(&sender, b"x", MSG_DONTWAIT);
            if result.is_err() {
                must_fail(result, EAGAIN, "a full receive queue");
                break;
            }
            count += 1;
            assert!(count < 4096);
        }
        assert_eq!(poll_one(&sender, POLLOUT, 0).unwrap(), 0);
        // SAFETY: epoll_create1 takes no pointers and returns a new descriptor.
        let fd = unsafe { epoll_create1(0) };
        assert!(fd >= 0);
        // SAFETY: this test owns the new descriptor.
        let epoll = unsafe { OwnedFd::from_raw_fd(fd) };
        epoll_add(epoll.as_raw_fd(), sender.as_raw_fd(), EPOLLOUT | EPOLLET, 1);
        assert!(epoll_events(epoll.as_raw_fd(), 0).is_empty());
        receiver.recv(&mut [0]).unwrap();
        assert_eq!(poll_one(&sender, POLLOUT, 0).unwrap(), POLLOUT);
        assert_eq!(epoll_events(epoll.as_raw_fd(), 0), [(EPOLLOUT, 1)]);
        assert!(epoll_events(epoll.as_raw_fd(), 0).is_empty());
    }
}
