//! A sender that waits for room in its send buffer hears of what happens to
//! its socket meanwhile, long before there is room, and it sleeps until then.

use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::channel;
use std::time::Duration;

use cases::cputime::{clock, CLOCK_THREAD};
use cases::identity::{expect, must};
use cases::ipc::until;
use cases::net::*;
use cases::networks::Machine;
use cases::raw::{call, Sys};
use cases::tunnel::checksum;

/// Bytes a second, so that a packet leaves about every second.
const RATE: u32 = 1_000;
/// Bytes that may wait: more than a send buffer lets a socket have there.
const LIMIT: u32 = 1_000_000;
/// What a thread may work that sleeps nearly all the time.
const WORK: Duration = Duration::from_millis(100);

const IPPROTO_ICMP: i32 = 1;
const IPPROTO_UDP: i32 = 17;
const EPIPE: i32 = 32;
const ECONNREFUSED: i32 = 111;

/// An echo request, which a UDP socket sends as it would anything else.
fn message() -> Vec<u8> {
    [&[8, 0, 0, 0, 0, 0, 0, 1][..], &[7; 1000]].concat()
}

/// Fills the send buffer of `socket`, does `event` once another send waits,
/// and expects that this one fails with `error`.
fn wakes(what: &str, socket: &UdpSocket, error: i32, event: impl FnOnce()) {
    must(socket.set_nonblocking(true), "O_NONBLOCK");
    let mut count = 0;
    let full = loop {
        match socket.send(&message()) {
            Ok(_) => count += 1,
            Err(error) => break error,
        }
        assert!(count < 1000, "{what}: no end of room");
    };
    expect(full.raw_os_error(), Some(EAGAIN), what);
    must(socket.set_nonblocking(false), "O_NONBLOCK");
    std::thread::scope(|scope| {
        let (tell, told) = channel();
        let waiter = scope.spawn(move || {
            must(tell.send(must(call(Sys::gettid, []), "gettid")), "a number");
            let began = clock(CLOCK_THREAD);
            let result = socket.send(&message());
            (result, clock(CLOCK_THREAD) - began)
        });
        let thread = must(told.recv(), "the number of the thread");
        until("a sender going to sleep", || {
            let stat = std::fs::read_to_string(format!("/proc/self/task/{thread}/stat"));
            let stat = stat.unwrap_or_default();
            let state = stat.rsplit(')').next().unwrap_or_default().trim();
            state.starts_with('S')
        });
        event();
        let (result, work) = waiter.join().expect("the sender");
        let failed = result.err().and_then(|error| error.raw_os_error());
        expect(failed, Some(error), what);
        assert!(work < WORK, "{what}: it worked {work:?} as it waited");
    });
}

/// Has `there` say that nobody takes what `socket` sent with `protocol` to
/// `to`, of which the error quotes `ports`, the start behind the IP header.
fn refuse(there: &Machine, protocol: i32, ports: [u8; 4]) {
    let mut quoted = [0; 28];
    quoted[..12].copy_from_slice(&[0x45, 0, 4, 12, 0, 0, 0, 0, 64, protocol as u8, 0, 0]);
    quoted[12..16].copy_from_slice(&[10, 9, 0, 1]);
    quoted[16..20].copy_from_slice(&[10, 9, 0, 2]);
    match protocol {
        IPPROTO_ICMP => {
            quoted[20] = 8;
            quoted[24..26].copy_from_slice(&ports[..2]);
        }
        _ => quoted[20..24].copy_from_slice(&ports),
    }
    // Destination unreachable, port unreachable.
    let mut error = [&[3, 3, 0, 0, 0, 0, 0, 0][..], &quoted].concat();
    let sum = checksum(&error);
    error[2..4].copy_from_slice(&sum.to_be_bytes());
    let raw = there.on(|| must(socket_of(AF_INET, SOCK_RAW, IPPROTO_ICMP), "a raw socket"));
    let to: SocketAddr = "10.9.0.1:0".parse().unwrap();
    must(connect(&raw, to), "connect");
    must(send(&raw, &error, 0), "an error");
}

fn main() {
    let (here, there) = (Machine::new(), Machine::new());
    here.join("out", &there, "in");
    here.address("out", "10.9.0.1/24");
    there.address("in", "10.9.0.2/24");
    here.slow_down("out", RATE, LIMIT);
    here.set("ipv4/ping_group_range", "0 0");
    // Without it the other machine would send errors of its own.
    let receiver = there.on(|| must(UdpSocket::bind("10.9.0.2:7000"), "a receiver"));
    let to = must(receiver.local_addr(), "its address");
    let open = |protocol| {
        let socket = here.on(|| must(socket_of(AF_INET, SOCK_DGRAM, protocol), "a socket"));
        let socket = UdpSocket::from(socket);
        must(socket.connect(to), "connect");
        let port = must(socket.local_addr(), "its address").port();
        (socket, port.to_be_bytes())
    };

    for (what, protocol) in [("ping", IPPROTO_ICMP), ("datagram", IPPROTO_UDP)] {
        let (socket, [high, low]) = open(protocol);
        let [other_high, other_low] = to.port().to_be_bytes();
        let ports = [high, low, other_high, other_low];
        wakes(what, &socket, ECONNREFUSED, || {
            refuse(&there, protocol, ports)
        });
    }
    let (socket, _) = open(IPPROTO_UDP);
    wakes("shut down", &socket, EPIPE, || {
        const SHUT_WR: i32 = 1;
        must(shutdown(&socket, SHUT_WR), "shutdown");
    });
}
