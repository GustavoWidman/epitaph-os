//! Small datagrams on `lo` and between the ends of a `veth`, from one thread on
//! one CPU that has both sockets: there and back, and sends alone.

use std::net::UdpSocket;
use std::time::Instant;

use cases::namespaces::must;
use cases::networks::Machine;
use cases::{bench, cpu};

const BYTES: usize = 64;
const TURNS: usize = 41;

/// The median of [`TURNS`] of `one`, in ns for each of `count`.
fn median(count: u32, mut one: impl FnMut()) -> f64 {
    let mut took: Vec<f64> = (0..TURNS)
        .map(|_| {
            let start = Instant::now();
            (0..count).for_each(|_| one());
            start.elapsed().as_secs_f64() * 1e9 / f64::from(count)
        })
        .collect();
    took.sort_by(f64::total_cmp);
    took[TURNS / 2]
}

fn rows(name: &str, here: &UdpSocket, there: &UdpSocket, report: &mut dyn FnMut(&str, f64, &str)) {
    must(
        here.connect(must(there.local_addr(), "an address")),
        "connect",
    );
    must(
        there.connect(must(here.local_addr(), "an address")),
        "connect",
    );
    let mut buffer = [7u8; BYTES];
    let mut trip = || {
        must(here.send(&buffer), "send");
        must(there.recv(&mut buffer), "recv");
        must(there.send(&buffer), "send");
        must(here.recv(&mut buffer), "recv");
    };
    (0..2000).for_each(|_| trip());
    report(&format!("udp_trip_{name}"), median(2000, &mut trip), "ns");
    // As many at a time as the other end has room for.
    let batch = || {
        for _ in 0..32 {
            must(here.send(&buffer), "send");
        }
        let mut read = [0; BYTES];
        for _ in 0..32 {
            must(there.recv(&mut read), "recv");
        }
    };
    report(
        &format!("udp_batch_{name}"),
        median(100, batch) / 32.0,
        "ns",
    );
}

fn main() {
    let mut report = bench::report();
    must(cpu::set_affinity(&cpu::mask_of(&[1])), "affinity");
    let (one, other) = (Machine::new(), Machine::new());
    let bind = |address: &str| must(UdpSocket::bind(address), "bind");
    one.raise("lo");
    let (here, there) = one.on(|| (bind("127.0.0.1:0"), bind("127.0.0.1:0")));
    rows("lo", &here, &there, &mut |a, b, c| report(a, b, c));
    one.join("a", &other, "b");
    one.address("a", "10.3.0.1/24");
    other.address("b", "10.3.0.2/24");
    let here = one.on(|| bind("10.3.0.1:0"));
    let there = other.on(|| bind("10.3.0.2:0"));
    rows("veth", &here, &there, &mut |a, b, c| report(a, b, c));
}
