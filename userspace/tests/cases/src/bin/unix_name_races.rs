//! What a datagram sent by name meets as its receiver closes, and the name
//! that a sender gets as two of its threads send at once.

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::sync::Barrier;
use std::thread;

use cases::net::*;
use cases::unix::SO_PASSCRED;

const PATH: &str = "/tmp/unix-name-races";

fn main() {
    let name = SocketAddr::from_abstract_name("unix-name-races").unwrap();
    let path = SocketAddr::from_pathname(PATH).unwrap();
    for round in 0..500 {
        for address in [&name, &path] {
            closes_beside_a_send(address, round);
        }
        names_itself_once(&name);
    }
}

/// Sends until the receiver is gone, which nothing but `ECONNREFUSED` tells,
/// also to a sender that waits for room.
fn closes_beside_a_send(address: &SocketAddr, round: u32) {
    let _ = std::fs::remove_file(PATH);
    let receiver = UnixDatagram::bind_addr(address).unwrap();
    let sender = UnixDatagram::unbound().unwrap();
    let start = Barrier::new(2);
    thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            let refused = loop {
                match sender.send_to_addr(b"x", address) {
                    Ok(sent) => assert_eq!(sent, 1),
                    Err(err) => break err,
                }
            };
            assert_eq!(refused.raw_os_error(), Some(ECONNREFUSED), "{refused}");
        });
        start.wait();
        for _ in 0..round * 8 {
            std::hint::spin_loop();
        }
        drop(receiver);
    });
    must_fail(
        sender.send_to_addr(b"x", address),
        ECONNREFUSED,
        "a send after the close",
    );
    let _ = std::fs::remove_file(PATH);
    let next = UnixDatagram::bind_addr(address).unwrap();
    assert_eq!(sender.send_to_addr(b"y", address).unwrap(), 1);
    assert_eq!(next.recv(&mut [0; 2]).unwrap(), 1);
}

/// Both messages come from the one name that the sender has after that.
fn names_itself_once(address: &SocketAddr) {
    let receiver = UnixDatagram::bind_addr(address).unwrap();
    let sender = UnixDatagram::unbound().unwrap();
    set_int(&sender, SOL_SOCKET, SO_PASSCRED, 1).unwrap();
    let start = Barrier::new(2);
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                start.wait();
                assert_eq!(sender.send_to_addr(b"x", address).unwrap(), 1);
            });
        }
    });
    let own = sender.local_addr().unwrap();
    assert!(own.as_abstract_name().is_some());
    for _ in 0..2 {
        let (_, from) = receiver.recv_from(&mut [0]).unwrap();
        assert_eq!(from.as_abstract_name(), own.as_abstract_name());
    }
}
