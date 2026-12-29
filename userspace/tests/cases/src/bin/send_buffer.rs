//! A datagram that waits on its way out takes part of the send buffer of its
//! socket. Once that is full a sender waits, or hears `EAGAIN`, and goes on
//! when packets left; none of them is lost.
//!
//! The packets wait in `fq`, for the time of departure they were given.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;

use cases::ev::{epoll_add, epoll_create1, epoll_events};
use cases::identity::expect;
use cases::namespaces::must;
use cases::net::{get_opt, poll_one, raw, set_opt};
use cases::networks::*;
use cases::raw::{call, Sys};

const SOL_SOCKET: i32 = 1;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_TXTIME: i32 = 61;
const SIOCOUTQ: i32 = 0x5411;
const POLLOUT: i16 = 4;
const EPOLLOUT: u32 = 4;
const EPOLLET: u32 = 1 << 31;

/// How long the packets wait. A sender fills its buffer in a small part of it.
const WAIT: Duration = Duration::from_millis(700);
/// What Linux counts for a datagram of [`DATA`].
const COST: i32 = 2304;
const DATA: [u8; 1000] = [7; 1000];

fn now() -> u64 {
    let mut time = [0u64; 2];
    must(
        call(Sys::clock_gettime, [1, time.as_mut_ptr() as u64]),
        "clock_gettime",
    );
    time[0] * 1_000_000_000 + time[1]
}

struct Way {
    sender: UdpSocket,
    receiver: UdpSocket,
    to: SocketAddr,
}

impl Way {
    fn new(from: &Machine, address: &str, to: &Machine, there: &str) -> Way {
        let bind = |address: &str| must(UdpSocket::bind((address, 0)), "bind");
        let sender = from.on(|| bind(address));
        let receiver = to.on(|| bind(there));
        must(
            set_opt(&sender, SOL_SOCKET, SO_TXTIME, &[1i32, 0]),
            "SO_TXTIME",
        );
        must(
            set_opt(&receiver, SOL_SOCKET, SO_RCVBUF, &(1i32 << 20)),
            "SO_RCVBUF",
        );
        must(
            receiver.set_read_timeout(Some(Duration::from_secs(20))),
            "a timeout",
        );
        let to = must(receiver.local_addr(), "an address");
        Way {
            sender,
            receiver,
            to,
        }
    }

    fn send(&self, at: u64) -> std::io::Result<()> {
        let kind = (SOL_SOCKET, SO_TXTIME);
        send_with(&self.sender, self.to, kind, &at.to_ne_bytes(), &DATA)
    }

    /// Fills the send buffer with packets that leave at `at`, and returns how
    /// many there are.
    fn fill(&self, at: u64) -> i32 {
        must(self.sender.set_nonblocking(true), "O_NONBLOCK");
        let mut count = 0;
        loop {
            match self.send(at) {
                Ok(()) => count += 1,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return count,
                Err(error) => panic!("datagram {count}: {error}"),
            }
            assert!(count < 1000, "no end of room");
        }
    }

    /// What the packets take.
    fn taken(&self) -> i32 {
        let mut taken = 0i32;
        // SAFETY: SIOCOUTQ writes one integer.
        let result = unsafe { raw::ioctl(self.sender.as_raw_fd(), SIOCOUTQ, &mut taken) };
        expect(result, 0, "SIOCOUTQ");
        taken
    }

    fn receive(&self, count: i32) {
        let mut data = [0; 2000];
        for at in 0..count {
            let length = must(self.receiver.recv(&mut data), &format!("datagram {at}"));
            expect(length, DATA.len(), "a length");
        }
    }

    fn is_writable(&self) -> bool {
        must(poll_one(&self.sender, POLLOUT, 0), "poll") & POLLOUT != 0
    }
}

fn after(wait: Duration) -> u64 {
    now() + wait.as_nanos() as u64
}

/// Runs the checks over one way, whose packets `fq` holds.
fn check(way: &Way) {
    let most: i32 = must(get_opt(&way.sender, SOL_SOCKET, SO_SNDBUF), "SO_SNDBUF");
    assert!(way.is_writable());
    expect(way.taken(), 0, "nothing sent");

    // It is full, and `poll` says so until half of it is free.
    let at = after(WAIT);
    let count = way.fill(at);
    assert!(now() < at, "it took too long to fill the buffer");
    expect(count, (most + COST - 1) / COST, "datagrams in the buffer");
    expect(way.taken(), count * COST, "what they take");
    assert!(!way.is_writable());
    let ready = must(poll_one(&way.sender, POLLOUT, 20_000), "poll");
    assert!(ready & POLLOUT != 0 && now() >= at, "writable too early");
    way.receive(count);
    eventually("an empty buffer", || way.taken() == 0);

    // A sender that waits sleeps until packets left.
    let at = after(WAIT);
    let count = way.fill(at);
    must(way.sender.set_nonblocking(false), "O_NONBLOCK");
    must(way.send(0), "a send that waits");
    assert!(now() >= at, "it did not wait");
    way.receive(count + 1);

    // One that waits for less time than that hears of it.
    let at = after(WAIT);
    let count = way.fill(at);
    must(way.sender.set_nonblocking(false), "O_NONBLOCK");
    let timeout = Duration::from_millis(50);
    must(way.sender.set_write_timeout(Some(timeout)), "SO_SNDTIMEO");
    let error = way.send(0).expect_err("no room").kind();
    assert!(now() < at && error == ErrorKind::WouldBlock, "{error}");
    must(way.sender.set_write_timeout(None), "SO_SNDTIMEO");

    // An edge comes with the room, and with a larger buffer.
    // SAFETY: plain call.
    let watch = unsafe { epoll_create1(0) };
    epoll_add(watch, way.sender.as_raw_fd(), EPOLLOUT | EPOLLET, 1);
    expect(epoll_events(watch, 0).len(), 0, "events of a full buffer");
    assert!(now() < at, "it took too long");
    expect(epoll_events(watch, 20_000).len(), 1, "events of a buffer");
    assert!(now() >= at, "an event too early");
    way.receive(count);
}

/// Packets that wait keep no socket: its port is free once it is closed.
fn close(way: Way, machine: &Machine) {
    let at = after(WAIT);
    let count = way.fill(at);
    let address = must(way.sender.local_addr(), "an address");
    let Way {
        sender,
        receiver,
        to,
    } = way;
    drop(sender);
    let sender = machine.on(|| must(UdpSocket::bind(address), "the port of a closed socket"));
    assert!(now() < at, "it took too long");
    let way = Way {
        sender,
        receiver,
        to,
    };
    way.receive(count);
}

fn to_another() {
    let (here, there) = (Machine::new(), Machine::new());
    here.join("out", &there, "in");
    here.address("out", "10.9.0.1/24");
    there.address("in", "10.9.0.2/24");
    here.queue("out", "fq");
    let way = Way::new(&here, "10.9.0.1", &there, "10.9.0.2");
    check(&way);
    close(way, &here);
}

fn to_itself() {
    let here = Machine::new();
    here.queue("lo", "fq");
    let way = Way::new(&here, "127.0.0.1", &here, "127.0.0.1");
    check(&way);
    close(way, &here);
}

/// Each way waits for seconds.
fn main() {
    at_once(&[("another", to_another), ("itself", to_itself)]);
}
