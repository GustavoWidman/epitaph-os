//! How long it takes to send 100 bytes to a unix datagram socket: to the peer,
//! to an abstract name and to a path, into a queue that nobody waits at and to
//! a receiver on another CPU that takes each at once. The numbers are not
//! judged.

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::thread;
use std::time::Instant;

use cases::bench::report;
use cases::cpu;
use cases::identity::must;

/// Fewer than Linux lets wait at a socket.
const BATCH: usize = 8;
const ROUNDS: usize = 2001;
const DATA: [u8; 100] = [0x5a; 100];

/// The median of `samples`, each the nanoseconds of a batch, for one of it.
fn median(mut samples: Vec<u128>) -> f64 {
    samples.sort_unstable();
    samples[samples.len() / 2] as f64 / BATCH as f64
}

/// The time of one `send` and one `receive`, with no one waiting at either.
fn queued(mut send: impl FnMut(), mut receive: impl FnMut()) -> (f64, f64) {
    let (mut sent, mut received) = (Vec::new(), Vec::new());
    for _ in 0..ROUNDS {
        let start = Instant::now();
        (0..BATCH).for_each(|_| send());
        sent.push(start.elapsed().as_nanos());
        let start = Instant::now();
        (0..BATCH).for_each(|_| receive());
        received.push(start.elapsed().as_nanos());
    }
    (median(sent), median(received))
}

/// The time of one `send` while another thread receives all the time.
fn drained(cpu: usize, mut send: impl FnMut(), mut receive: impl FnMut() + Send) -> f64 {
    thread::scope(|scope| {
        scope.spawn(move || {
            cpu::pin(cpu);
            (0..ROUNDS * BATCH).for_each(|_| receive());
        });
        let batch = |_| {
            let start = Instant::now();
            (0..BATCH).for_each(|_| send());
            start.elapsed().as_nanos()
        };
        median((0..ROUNDS).map(batch).collect())
    })
}

fn main() {
    let cpus = cpu::usable();
    cpu::pin(*cpus.last().expect("a CPU"));
    let mut report = report();
    let path = format!("/tmp/unix-bench-{}", std::process::id());
    let name = must(SocketAddr::from_abstract_name(b"unix-bench"), "a name");
    let at_path = must(UnixDatagram::bind(&path), &path);
    let at_name = must(UnixDatagram::bind_addr(&name), "bind");
    let sender = must(UnixDatagram::unbound(), "a socket");
    let connected = must(UnixDatagram::unbound(), "a socket");
    must(connected.connect(&path), &path);
    let receive = |socket: &UnixDatagram| {
        let mut data = [0; DATA.len()];
        assert_eq!(must(socket.recv(&mut data), "recv"), DATA.len());
    };
    let to_peer = || assert_eq!(must(connected.send(&DATA), "send"), DATA.len());
    let to_path = || assert_eq!(must(sender.send_to(&DATA, &path), &path), DATA.len());
    let to_name = || {
        let sent = sender.send_to_addr(&DATA, &name);
        assert_eq!(must(sent, "a name"), DATA.len());
    };
    let ways: [(&str, &(dyn Fn() + Sync), &UnixDatagram); 3] = [
        ("peer", &to_peer, &at_path),
        ("name", &to_name, &at_name),
        ("path", &to_path, &at_path),
    ];
    for (way, send, socket) in ways {
        let (sent, received) = queued(send, || receive(socket));
        report(&format!("unix_{way}_send"), sent, "ns");
        report(&format!("unix_{way}_receive"), received, "ns");
    }
    if cpus.len() > 1 {
        for (way, send, socket) in ways {
            let sent = drained(cpus[0], send, || receive(socket));
            report(&format!("unix_{way}_send_to_waiting"), sent, "ns");
        }
    }
    let stat = || {
        must(std::fs::metadata(&path), &path);
    };
    let (stat, _) = queued(stat, || ());
    report("unix_path_stat", stat, "ns");
    must(std::fs::remove_file(&path), &path);
}
