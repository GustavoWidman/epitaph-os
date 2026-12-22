//! What a WireGuard tunnel between two machines moves: one TCP stream, which
//! also goes over the wire alone, pings while nothing else is on the way and
//! while the stream fills the tunnel, and datagrams as fast as a program that
//! waits for room can send them. Each prints one line `bench <name> <value>
//! <unit>` to /dev/console. The numbers are not judged.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::bench::{self, mib_per_second};
use cases::fail;
use cases::namespaces::must;
use cases::net::*;
use cases::wireguard::{pair, End};

const IPPROTO_ICMP: i32 = 1;
const STREAM: Duration = Duration::from_millis(1500);
/// How long a stream runs before anything is timed.
const START: Duration = Duration::from_millis(200);
const PINGS: usize = 400;
/// How long they may take, where they are slow.
const PINGING: Duration = Duration::from_secs(4);

/// Has a TCP stream go to `address` of `far` while `work` runs, and returns
/// what came of both: MiB per second, and what `work` returned.
fn stream<T>(near: &End, far: &End, address: &str, work: impl FnOnce() -> T) -> (f64, T) {
    let listener = far.machine.on(|| TcpListener::bind((address, 0)));
    let listener = must(listener, "a listener");
    let to = must(listener.local_addr(), "an address");
    let sender = near.machine.on(|| TcpStream::connect(to));
    let mut sender = must(sender, "a connection");
    let (mut receiver, _) = must(listener.accept(), "a connection");
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            let data = vec![7; 256 << 10];
            while !done.load(Ordering::Relaxed) {
                must(sender.write_all(&data), "a stream");
            }
            must(sender.shutdown(std::net::Shutdown::Write), "its end");
        });
        let rate = scope.spawn(move || {
            let mut data = vec![0; 256 << 10];
            let (mut start, mut came) = (Instant::now(), 0);
            let begun = start;
            let mut last = start;
            loop {
                match must(receiver.read(&mut data), "a stream") {
                    0 => return mib_per_second(came, last - start),
                    _ if last - begun < START => {
                        last = Instant::now();
                        start = last;
                    }
                    length => {
                        last = Instant::now();
                        came += length;
                    }
                }
            }
        });
        thread::sleep(START);
        let made = work();
        done.store(true, Ordering::Relaxed);
        (rate.join().unwrap(), made)
    })
}

/// The microseconds that pings to `10.8.0.2` take, the middle one and the one
/// that 99 in 100 are not above.
fn pings(near: &End) -> (f64, f64) {
    near.machine.set("ipv4/ping_group_range", "0 0");
    let socket = near
        .machine
        .on(|| socket_of(AF_INET, SOCK_DGRAM, IPPROTO_ICMP));
    let socket = UdpSocket::from(must(socket, "a ping socket"));
    must(socket.connect("10.8.0.2:0"), "connect");
    must(
        socket.set_read_timeout(Some(Duration::from_millis(500))),
        "a timeout",
    );
    let mut lost = 0;
    let mut times = Vec::new();
    let begun = Instant::now();
    for sequence in 0..PINGS as u16 {
        let [high, low] = sequence.to_be_bytes();
        let mut request = [0; 64];
        request[0] = 8;
        request[6..8].copy_from_slice(&[high, low]);
        let start = Instant::now();
        must(socket.send(&request), "a ping");
        let mut reply = [0; 128];
        loop {
            match socket.recv(&mut reply) {
                Ok(_) if reply[6..8] == [high, low] => {
                    times.push(start.elapsed().as_secs_f64() * 1e6);
                    break;
                }
                Ok(_) => {}
                Err(_) => {
                    lost += 1;
                    break;
                }
            }
        }
        if begun.elapsed() > PINGING {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    let sent = times.len() + lost;
    if times.len() < sent / 2 {
        fail(format!("{lost} of {sent} pings lost"));
    }
    // One that is lost took longer than any.
    times.resize(sent, 500_000.0);
    times.sort_by(f64::total_cmp);
    (times[sent / 2], times[sent * 99 / 100])
}

/// Sends datagrams for a while and returns the MiB per second that came, and
/// how many of 100 did not.
fn datagrams(near: &End, far: &End) -> (f64, f64) {
    let there = far.machine.on(|| UdpSocket::bind("10.8.0.2:0"));
    let there = must(there, "a socket");
    let to = must(there.local_addr(), "an address");
    let here = near.machine.on(|| UdpSocket::bind("10.8.0.1:0"));
    let here = must(here, "a socket");
    must(here.connect(to), "connect");
    let wait = Duration::from_millis(300);
    must(there.set_read_timeout(Some(wait)), "a timeout");
    let receiver = thread::spawn(move || {
        let (mut came, mut data) = (0, [0; 1500]);
        while there.recv(&mut data).is_ok() {
            came += 1;
        }
        came
    });
    let (start, data) = (Instant::now(), [0; 1200]);
    let mut sent = 0;
    while start.elapsed() < STREAM {
        must(here.send(&data), "a datagram");
        sent += 1;
    }
    let elapsed = start.elapsed();
    let came = receiver.join().unwrap();
    let lost = 100.0 * (sent - came) as f64 / sent as f64;
    (mib_per_second(came * data.len(), elapsed), lost)
}

fn main() {
    let mut report = bench::report();
    let (near, far) = pair(false);
    near.reaches(&far, "10.8.0.2");
    let nothing = || thread::sleep(STREAM);
    let (plain, ()) = stream(&near, &far, "10.7.0.2", nothing);
    report("wireguard_wire", plain, "MiB/s");
    let (middle, most) = pings(&near);
    report("wireguard_ping", middle, "us");
    report("wireguard_ping_p99", most, "us");
    let (sealed, ()) = stream(&near, &far, "10.8.0.2", nothing);
    report("wireguard_tcp", sealed, "MiB/s");
    let (_, (middle, most)) = stream(&near, &far, "10.8.0.2", || pings(&near));
    report("wireguard_ping_loaded", middle, "us");
    report("wireguard_ping_loaded_p99", most, "us");
    let (came, lost) = datagrams(&near, &far);
    report("wireguard_udp", came, "MiB/s");
    report("wireguard_udp_lost", lost, "%");
}
