//! A signal ends a call on a socket that has a timeout, also with
//! `SA_RESTART`, and one without goes on. A TCP connection has the send
//! timeout to be made in.

use cases::ipc::{catch, interrupt};
use cases::net::*;
use cases::raw::EINTR;
use cases::sys;
use cases::turns::is_epitaph;
use cases::unix::pair;
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

const SIGUSR1: i32 = 10;
const LONG: Duration = Duration::from_secs(60);

fn main() {
    catch(SIGUSR1, sys::SA_RESTART);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    sender.connect(udp.local_addr().unwrap()).unwrap();
    let [unix, other] = pair(SOCK_STREAM);
    interrupted(&server.into(), &client.into(), "TCP");
    interrupted(&udp.into(), &sender.into(), "UDP");
    interrupted(&unix, &other, "Unix");
    let uevents = socket_of(AF_NETLINK, SOCK_RAW, 15).unwrap();
    assert_eq!(with_signal(&uevents, Some(LONG)), Err(EINTR));
    connect_timeout();
}

/// The receive of a child that a signal comes to once it sleeps.
fn with_signal(socket: &OwnedFd, timeout: Option<Duration>) -> Result<u8, i32> {
    let timeout = Timeval::of(timeout.unwrap_or_default());
    set_opt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout).unwrap();
    let child = sys::spawn(|| match recv(socket, &mut [0], 0) {
        Ok(count) => 100 + count as i32,
        Err(err) => err.raw_os_error().unwrap(),
    });
    interrupt(child, SIGUSR1);
    if timeout == Timeval::default() {
        // It sleeps again, until what the caller sends comes.
        interrupt(child, SIGUSR1);
    }
    match sys::exit_code(sys::wait(child)).unwrap() {
        code @ 100.. => Ok(code as u8 - 100),
        code => Err(code),
    }
}

fn interrupted(socket: &OwnedFd, peer: &OwnedFd, what: &str) {
    assert_eq!(
        with_signal(socket, Some(LONG)),
        Err(EINTR),
        "{what} with a timeout"
    );
    let sender = sys::spawn(|| {
        std::thread::sleep(Duration::from_millis(50));
        send(peer, b"x", 0).unwrap();
        0
    });
    assert_eq!(with_signal(socket, None), Ok(1), "{what} without one");
    assert_eq!(sys::exit_code(sys::wait(sender)), Some(0));
}

/// Nobody answers once the queue of the listener is full.
fn connect_timeout() {
    let timeout = Duration::from_millis(50);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listen(&listener, 0).unwrap();
    let address = listener.local_addr().unwrap();
    let _waiting = TcpStream::connect(address).unwrap();
    let late = socket(AF_INET, SOCK_STREAM).unwrap();
    set_opt(&late, SOL_SOCKET, SO_SNDTIMEO, &Timeval::of(timeout)).unwrap();
    let start = Instant::now();
    must_fail(
        connect(&late, address),
        EINPROGRESS,
        "a connect that waits too long",
    );
    let took = start.elapsed();
    // Linux counts ticks, of which the first is over sooner.
    let tick = Duration::from_millis(if is_epitaph() { 0 } else { 10 });
    assert!(took >= timeout - tick, "gave up after {took:?}");
}
