//! The throughput of one TCP stream and the round trip of a small datagram
//! over a pair of `veth` interfaces, without and with queueing disciplines on
//! both. Each prints one line `bench <name> <value> <unit>` to /dev/console.
//! The numbers are not judged.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Instant;

use cases::bench::{self, mib_per_second};
use cases::fail;
use cases::namespaces::must;
use cases::networks::*;

const STREAM_BYTES: usize = 16 << 20;
const CHUNK: usize = 64 << 10;
const PINGS: u32 = 1000;

fn main() {
    let mut report = bench::report();
    let (one, other) = (Machine::new(), Machine::new());
    one.join("a", &other, "b");
    one.address("a", "10.3.0.1/24");
    other.address("b", "10.3.0.2/24");
    stream(&one, &other);
    for kind in ["noqueue", "pfifo", "fq_codel", "fq"] {
        if kind != "noqueue" {
            one.queue("a", kind);
            other.queue("b", kind);
        }
        report(&format!("veth_{kind}_tcp"), stream(&one, &other), "MiB/s");
        report(&format!("veth_{kind}_udp"), round_trip(&one, &other), "us");
    }
}

/// What one connection moves from `one` to `other`.
fn stream(one: &Machine, other: &Machine) -> f64 {
    let listener = other.on(|| must(TcpListener::bind("10.3.0.2:0"), "bind"));
    let address = must(listener.local_addr(), "an address");
    let mut sender = one.on(|| must(TcpStream::connect(address), "connect"));
    let (mut receiver, _) = must(listener.accept(), "accept");
    let start = Instant::now();
    let reader = thread::spawn(move || {
        let mut buffer = vec![0; CHUNK];
        let mut total = 0;
        loop {
            match must(receiver.read(&mut buffer), "read") {
                0 => return total,
                length => total += length,
            }
        }
    });
    let chunk = vec![0x5a; CHUNK];
    for _ in 0..STREAM_BYTES / CHUNK {
        must(sender.write_all(&chunk), "write");
    }
    drop(sender);
    let moved = reader
        .join()
        .unwrap_or_else(|_| fail("the reader panicked"));
    mib_per_second(moved, start.elapsed())
}

/// The microseconds that a datagram takes to `other` and back.
fn round_trip(one: &Machine, other: &Machine) -> f64 {
    let echo = other.on(|| must(UdpSocket::bind("10.3.0.2:0"), "bind"));
    let socket = one.on(|| must(UdpSocket::bind("10.3.0.1:0"), "bind"));
    must(
        socket.connect(must(echo.local_addr(), "an address")),
        "connect",
    );
    let answers = thread::spawn(move || {
        let mut buffer = [0; 64];
        for _ in 0..PINGS {
            let (length, from) = must(echo.recv_from(&mut buffer), "recv_from");
            must(echo.send_to(&buffer[..length], from), "send_to");
        }
    });
    let mut buffer = [0; 64];
    let start = Instant::now();
    for _ in 0..PINGS {
        must(socket.send(&buffer), "send");
        must(socket.recv(&mut buffer), "recv");
    }
    let took = start.elapsed();
    answers.join().unwrap_or_else(|_| fail("the echo panicked"));
    took.as_secs_f64() * 1e6 / f64::from(PINGS)
}
