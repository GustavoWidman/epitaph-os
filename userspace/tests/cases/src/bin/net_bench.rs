//! Loopback network timings: TCP throughput over one stream and over four,
//! the rate of TCP connections set up and torn down, and the round trip of a
//! small UDP datagram. Each prints one line `bench <name> <value> <unit>` to
//! /dev/console, where it lands in the boot's log on any kernel. The numbers
//! are not judged: the test passes whenever it runs to the end.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Instant;

use cases::bench::{self, mib_per_second};
use cases::fail;
use cases::net::must;
use cases::raw::{call, Sys};

const STREAM_BYTES: usize = 64 << 20;
const CHUNK: usize = 64 << 10;
/// Enough to take 20 ms.
const CONNECTIONS: u32 = 5000;
const PINGS: u32 = 3000;
const PING_BYTES: usize = 64;

fn main() {
    let mut report = bench::report();
    // The first streams after a boot go through memory that nothing has
    // touched yet. In a virtual machine, above all in one inside another,
    // that takes the host longer than the streams take.
    tcp_throughput(4);
    report("tcp_throughput_1stream", tcp_throughput(1), "MiB/s");
    report("tcp_throughput_4streams", tcp_throughput(4), "MiB/s");
    report("tcp_connect_accept_close", connection_rate(), "conn/s");
    report("udp_roundtrip_64b", udp_round_trip(), "us");
}

/// `streams` connections at once, each moving `STREAM_BYTES` from one
/// thread to another in `CHUNK` writes; the bytes all of them moved per
/// second.
fn tcp_throughput(streams: usize) -> f64 {
    let listener = must(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let addr = must(listener.local_addr(), "getsockname");
    let start = Instant::now();
    let senders: Vec<_> = (0..streams)
        .map(|_| {
            thread::spawn(move || {
                let mut stream = must(TcpStream::connect(addr), "connect");
                let chunk = vec![0x5au8; CHUNK];
                for _ in 0..STREAM_BYTES / CHUNK {
                    must(stream.write_all(&chunk), "write");
                }
            })
        })
        .collect();
    let receivers: Vec<_> = (0..streams)
        .map(|_| {
            let (mut stream, _) = must(listener.accept(), "accept");
            thread::spawn(move || {
                let mut buf = vec![0u8; CHUNK];
                let mut total = 0;
                loop {
                    match must(stream.read(&mut buf), "read") {
                        0 => return total,
                        n => total += n,
                    }
                }
            })
        })
        .collect();
    for sender in senders {
        sender.join().unwrap_or_else(|_| fail("a sender panicked"));
    }
    let moved: usize = receivers
        .into_iter()
        .map(|receiver| {
            receiver
                .join()
                .unwrap_or_else(|_| fail("a receiver panicked"))
        })
        .sum();
    mib_per_second(moved, start.elapsed())
}

/// Connections per second, each set up by `connect` and `accept` and torn
/// down by closing both ends.
fn connection_rate() -> f64 {
    let listener = must(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let addr = must(listener.local_addr(), "getsockname");
    // A port is chosen at random. Early in the boot of a machine that offers
    // no seed, that takes almost as long as the rest of a connect.
    let mut seed = [0u8; 1];
    if let Err(errno) = call(Sys::getrandom, [seed.as_mut_ptr() as u64, 1, 0]) {
        fail(format_args!("getrandom: errno {errno}"));
    }
    let start = Instant::now();
    for _ in 0..CONNECTIONS {
        let client = must(TcpStream::connect(addr), "connect");
        let (server, _) = must(listener.accept(), "accept");
        drop(client);
        drop(server);
    }
    f64::from(CONNECTIONS) / start.elapsed().as_secs_f64()
}

/// Microseconds per round trip of a 64-byte datagram bounced by another
/// thread.
fn udp_round_trip() -> f64 {
    let ours = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    let theirs = must(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), "bind");
    must(
        ours.connect(must(theirs.local_addr(), "getsockname")),
        "connect",
    );
    must(
        theirs.connect(must(ours.local_addr(), "getsockname")),
        "connect",
    );
    let echo = thread::spawn(move || {
        let mut buf = [0u8; PING_BYTES];
        for _ in 0..PINGS {
            let n = must(theirs.recv(&mut buf), "echo: recv");
            must(theirs.send(&buf[..n]), "echo: send");
        }
    });
    let ping = [0x42u8; PING_BYTES];
    let mut pong = [0u8; PING_BYTES];
    let start = Instant::now();
    for _ in 0..PINGS {
        must(ours.send(&ping), "send");
        must(ours.recv(&mut pong), "recv");
    }
    let elapsed = start.elapsed();
    echo.join()
        .unwrap_or_else(|_| fail("the echo thread panicked"));
    elapsed.as_secs_f64() * 1e6 / f64::from(PINGS)
}
