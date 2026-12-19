//! A connected sender loses writability when an unconnected receiver fills up,
//! and hears when that reads, closes or takes another peer, or when it turns
//! to another itself.

use cases::ev::{epoll_add, epoll_create1, epoll_events, EPOLLET, EPOLLOUT};
use cases::net::*;
use cases::raw::EPERM;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

fn main() {
    for _ in 0..10 {
        reading();
        closing();
        turning();
        taking_a_peer();
    }
}

fn name(name: &str) -> SocketAddr {
    SocketAddr::from_abstract_name(name).unwrap()
}

/// A receiver with a full queue, the sender that filled it, and an `epoll`
/// that has not heard of the sender yet.
fn full() -> (UnixDatagram, UnixDatagram, OwnedFd) {
    let receiver = UnixDatagram::bind_addr(&name("full-queue")).unwrap();
    let sender = UnixDatagram::unbound().unwrap();
    sender.connect_addr(&name("full-queue")).unwrap();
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
    (receiver, sender, epoll)
}

/// There is room for the sender, which it hears of once.
fn expect_room(sender: &UnixDatagram, epoll: &OwnedFd) {
    assert_eq!(poll_one(sender, POLLOUT, 0).unwrap(), POLLOUT);
    assert_eq!(epoll_events(epoll.as_raw_fd(), 0), [(EPOLLOUT, 1)]);
    assert!(epoll_events(epoll.as_raw_fd(), 0).is_empty());
}

fn reading() {
    let (receiver, sender, epoll) = full();
    receiver.recv(&mut [0]).unwrap();
    expect_room(&sender, &epoll);
    // Fill the queue again and reuse the same epoll registration.
    send(&sender, b"x", MSG_DONTWAIT).unwrap();
    must_fail(send(&sender, b"x", MSG_DONTWAIT), EAGAIN, "full again");
    assert_eq!(poll_one(&sender, POLLOUT, 0).unwrap(), 0);
    receiver.recv(&mut [0]).unwrap();
    expect_room(&sender, &epoll);
}

fn closing() {
    let (receiver, sender, epoll) = full();
    drop(receiver);
    expect_room(&sender, &epoll);
    must_fail(sender.send(b"x"), ECONNREFUSED, "a send to nobody");
}

fn turning() {
    let (_receiver, sender, epoll) = full();
    let other = UnixDatagram::bind_addr(&name("other")).unwrap();
    sender.connect_addr(&name("other")).unwrap();
    expect_room(&sender, &epoll);
    sender.send(b"x").unwrap();
    assert_eq!(other.recv(&mut [0]).unwrap(), 1);
}

/// What another peer makes of the queue is that it loses what others sent
/// only when it has a peer already.
fn taking_a_peer() {
    let (receiver, sender, epoll) = full();
    let _others = ["first", "second"].map(|other| {
        let socket = UnixDatagram::bind_addr(&name(other)).unwrap();
        receiver.connect_addr(&name(other)).unwrap();
        let room = epoll_events(epoll.as_raw_fd(), 0);
        match other {
            "first" => assert!(room.is_empty()),
            _ => assert_eq!(room, [(EPOLLOUT, 1)]),
        }
        socket
    });
    must_fail(sender.send(b"x"), EPERM, "a send to someone else's peer");
}
