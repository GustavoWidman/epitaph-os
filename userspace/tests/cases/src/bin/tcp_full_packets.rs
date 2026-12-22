//! What a program writes at once leaves in one packet as long as a card can
//! cut it, which is 45 segments of an Ethernet.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use cases::fail;
use cases::namespaces::must;
use cases::networks::Machine;

const LENGTH: usize = 45 * 1448;
/// Writes that open the congestion window, and those that count.
const EARLY: usize = 100;
const COUNTED: usize = 200;

/// The packets that `machine` sent through its `wire`.
fn sent(machine: &Machine) -> usize {
    let text = machine.on(|| std::fs::read_to_string("/proc/thread-self/net/dev"));
    must(text, "/proc/net/dev")
        .lines()
        .find_map(|line| line.trim().strip_prefix("wire:"))
        .and_then(|line| line.split_whitespace().nth(9)?.parse().ok())
        .unwrap_or_else(|| fail("no count of the wire"))
}

/// Writes `count` times, each after the other end has read the last one.
fn write(stream: &mut TcpStream, count: usize) {
    for _ in 0..count {
        must(stream.write_all(&[7; LENGTH]), "a write");
        must(stream.read_exact(&mut [0]), "an answer");
    }
}

fn main() {
    let (near, far) = (Machine::new(), Machine::new());
    near.join("wire", &far, "wire");
    near.address("wire", "10.9.0.1/24");
    far.address("wire", "10.9.0.2/24");
    let listener = must(far.on(|| TcpListener::bind("10.9.0.2:0")), "a listener");
    let to = must(listener.local_addr(), "an address");
    let mut stream = must(near.on(|| TcpStream::connect(to)), "a connection");
    let (mut other, _) = must(listener.accept(), "a connection");
    thread::scope(|scope| {
        scope.spawn(move || {
            let mut data = vec![0; LENGTH];
            for _ in 0..EARLY + COUNTED {
                must(other.read_exact(&mut data), "a read");
                must(other.write_all(&[1]), "an answer");
            }
        });
        write(&mut stream, EARLY);
        let before = sent(&near);
        write(&mut stream, COUNTED);
        let packets = sent(&near) - before;
        // An acknowledgment may go alone now and then.
        if packets > COUNTED * 5 / 4 {
            fail(format!("{packets} packets for {COUNTED} writes"));
        }
    });
}
