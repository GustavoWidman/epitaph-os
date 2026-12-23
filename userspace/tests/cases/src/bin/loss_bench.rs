//! The throughput of one TCP stream between two machines through a program that
//! passes their packets on: all of them in order, some of them later than those
//! behind them, and all but some. Each prints one line `bench <name> <value>
//! <unit>` to /dev/console. The numbers are not judged.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::bench::{self, mib_per_second};
use cases::fail;
use cases::namespaces::must;
use cases::networks::Machine;
use cases::tunnel::{Tunnel, IFF_NO_PI, IFF_TUN};

const CHUNK: usize = 64 << 10;
/// What a connection moves, unless it has moved for [`ENOUGH`] before.
const LENGTH: usize = 64 << 20;
const ENOUGH: Duration = Duration::from_secs(2);
/// Of so many packets one is lost or late.
const ONE_OF: u64 = 100;
/// How many packets overtake a late one.
const LATE_BY: usize = 20;
/// How long the program waits for a packet before it looks for one again.
const NAP: Duration = Duration::from_micros(20);

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    Late,
    Lost,
}

fn main() {
    let mut report = bench::report();
    for (name, fault) in [
        ("tunnel_tcp", Fault::None),
        ("tunnel_tcp_reordered", Fault::Late),
        ("tunnel_tcp_lossy", Fault::Lost),
    ] {
        report(name, stream(fault), "MiB/s");
    }
}

/// What a connection moves whose data packets have `fault`.
fn stream(fault: Fault) -> f64 {
    let (one, other) = (Machine::new(), Machine::new());
    let [near, far] = [(&one, "10.4.0.1"), (&other, "10.4.0.2")].map(|(machine, address)| {
        let tun = machine.on(|| Tunnel::nonblocking("tun0", IFF_TUN | IFF_NO_PI));
        machine.address("tun0", &format!("{address}/24"));
        machine.raise("tun0");
        tun
    });
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| pass(&near, &far, fault, &done));
        scope.spawn(|| pass(&far, &near, Fault::None, &done));
        let listener = other.on(|| must(TcpListener::bind("10.4.0.2:0"), "bind"));
        let address = must(listener.local_addr(), "an address");
        let mut sender = one.on(|| must(TcpStream::connect(address), "connect"));
        let (mut receiver, _) = must(listener.accept(), "accept");
        let start = Instant::now();
        let reader = scope.spawn(move || {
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
        for _ in 0..LENGTH / CHUNK {
            must(sender.write_all(&chunk), "write");
            if start.elapsed() > ENOUGH {
                break;
            }
        }
        drop(sender);
        let moved = reader
            .join()
            .unwrap_or_else(|_| fail("the reader panicked"));
        let took = start.elapsed();
        done.store(true, Ordering::Relaxed);
        mib_per_second(moved, took)
    })
}

/// Passes packets on from one device to another until it is `done`. The same
/// ones have a fault each time.
fn pass(from: &Tunnel, to: &Tunnel, fault: Fault, done: &AtomicBool) {
    let mut state = 88172645463325252u64;
    let mut late: VecDeque<(usize, Vec<u8>)> = VecDeque::new();
    let mut count = 0;
    while !done.load(Ordering::Relaxed) {
        let Ok(packet) = from.read_up_to(2048) else {
            thread::sleep(NAP);
            continue;
        };
        count += 1;
        while late.front().is_some_and(|(due, _)| *due <= count) {
            let (_, packet) = late.pop_front().expect("a late packet");
            let _ = to.write(&packet);
        }
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        // The handshake passes.
        let hit = packet.len() > 1000 && state.is_multiple_of(ONE_OF);
        match fault {
            Fault::Lost if hit => {}
            Fault::Late if hit => late.push_back((count + LATE_BY, packet)),
            _ => {
                let _ = to.write(&packet);
            }
        }
    }
}
