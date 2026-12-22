//! The last segment of what is sent gets lost, and nothing sent later shows it.
//! A probe asks for it long before the retransmission timeout. A CPU that its
//! host stops for a while may still let one run out, on Linux too, so that
//! holds for most rounds.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::namespaces::must;
use cases::networks::{tcp_count, Machine};
use cases::tunnel::{Tunnel, IFF_NO_PI, IFF_TUN};

const ROUNDS: usize = 10;
/// Several segments.
const LENGTH: usize = 6000;
/// How long the path waits for a packet before it looks for one again.
const NAP: Duration = Duration::from_micros(50);

const SYN: u8 = 2;

/// Where a TCP segment over IPv4 starts, how much data it has, and its flags.
fn parse(packet: &[u8]) -> Option<(u32, usize, u8)> {
    let header = usize::from(packet.first()? & 0xf) * 4;
    let data = header + usize::from(packet.get(header + 12)? >> 4) * 4;
    let start = packet.get(header + 4..header + 8)?;
    Some((
        u32::from_be_bytes(start.try_into().unwrap()),
        packet.len().checked_sub(data)?,
        packet[header + 13],
    ))
}

/// Passes packets on until it is `done`. The segment that ends a round is lost
/// the first time.
fn pass(from: &Tunnel, to: &Tunnel, done: &AtomicBool) {
    let mut first = 0u32;
    let mut lost = HashSet::new();
    while !done.load(Ordering::Relaxed) {
        let Ok(packet) = from.read_up_to(2048) else {
            thread::sleep(NAP);
            continue;
        };
        if let Some((start, length, flags)) = parse(&packet) {
            if flags & SYN != 0 {
                first = start.wrapping_add(1);
            }
            let end = start.wrapping_sub(first) as usize + length;
            if length > 0 && end.is_multiple_of(LENGTH) && lost.insert(end) {
                continue;
            }
        }
        let _ = to.write(&packet);
    }
}

fn main() {
    let (one, other) = (Machine::new(), Machine::new());
    let [near, far] = [(&one, "10.4.0.1"), (&other, "10.4.0.2")].map(|(machine, address)| {
        let tun = machine.on(|| Tunnel::nonblocking("tun0", IFF_TUN | IFF_NO_PI));
        machine.address("tun0", &format!("{address}/24"));
        machine.raise("tun0");
        tun
    });
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| pass(&near, &far, &done));
        scope.spawn(|| pass(&far, &near, &done));
        let listener = must(other.on(|| TcpListener::bind("10.4.0.2:0")), "a listener");
        let to = must(listener.local_addr(), "an address");
        let mut sender = must(one.on(|| TcpStream::connect(to)), "a connection");
        let (mut receiver, _) = must(listener.accept(), "a connection");
        for _ in 0..ROUNDS {
            must(sender.write_all(&[7; LENGTH]), "a round");
            must(receiver.read_exact(&mut [0; LENGTH]), "a round");
            must(receiver.write_all(&[7]), "an answer");
            must(sender.read_exact(&mut [0]), "an answer");
        }
        done.store(true, Ordering::Relaxed);
    });
    let count = |name| tcp_count(&one, name) as usize;
    let (probes, timeouts) = (count("TCPLossProbes"), count("TCPTimeouts"));
    if probes <= ROUNDS / 2 || timeouts >= ROUNDS / 2 {
        fail(format!(
            "{probes} probes and {timeouts} timeouts for {ROUNDS} lost ends"
        ));
    }
}
