//! New records and a peer's write shutdown wake edge-triggered readers.

use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLRDHUP};
use cases::net::*;
use cases::unix::*;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

fn main() {
    for _ in 0..10 {
        for kind in KINDS {
            let [a, b] = pair(kind);
            // SAFETY: the call takes no pointers.
            let fd = unsafe { epoll_create1(0) };
            assert!(fd >= 0);
            // SAFETY: this test owns the new descriptor.
            let _epoll = unsafe { OwnedFd::from_raw_fd(fd) };
            epoll_add(fd, b.as_raw_fd(), EPOLLIN | EPOLLRDHUP | EPOLLET, 1);
            for _ in 0..2 {
                send(&a, b"x", 0).unwrap();
                assert_eq!(epoll_events(fd, 0), [(EPOLLIN, 1)]);
                assert!(epoll_events(fd, 0).is_empty());
            }
            for _ in 0..2 {
                assert_eq!(recv(&b, &mut [0], MSG_DONTWAIT).unwrap(), 1);
            }
            shutdown(&a, SHUT_WR).unwrap();
            if kind != SOCK_DGRAM {
                assert_eq!(epoll_events(fd, 0), [(EPOLLIN | EPOLLRDHUP, 1)]);
            }
            assert!(epoll_events(fd, 0).is_empty());
            drop(a);
            if kind != SOCK_DGRAM {
                assert_eq!(epoll_events(fd, 0), [(EPOLLIN | EPOLLRDHUP | EPOLLHUP, 1)]);
            }
            assert!(epoll_events(fd, 0).is_empty());
        }
    }
}
