//! The short last segment of a write leaves with the full ones before it,
//! although none of them is acknowledged. That of the next write waits.

use std::collections::BTreeSet;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::namespaces::must;
use cases::net::IPPROTO_TCP;
use cases::networks::Machine;
use cases::tunnel::{Tunnel, IFF_NO_PI, IFF_TUN};

/// Three full segments and one of 100 bytes.
const FULL: usize = 1448;
const LENGTH: usize = 3 * FULL + 100;
/// How long the path waits for a packet before it looks for one again.
const NAP: Duration = Duration::from_micros(50);

/// How much data a TCP segment over IPv4 has, and where it starts. The system
/// sends packets of its own as well, such as those that look for a router.
fn parse(packet: &[u8]) -> Option<(u32, usize)> {
    if packet.first()? >> 4 != 4 || i32::from(*packet.get(9)?) != IPPROTO_TCP {
        return None;
    }
    let header = usize::from(packet.first()? & 0xf) * 4;
    let data = header + usize::from(packet.get(header + 12)? >> 4) * 4;
    let start = packet.get(header + 4..header + 8)?;
    let start = u32::from_be_bytes(start.try_into().unwrap());
    Some((start, packet.len().checked_sub(data)?))
}

/// The lengths of the segments with data that come within `time` or until
/// `count` did, each once.
fn segments(from: &Tunnel, count: usize, time: Duration) -> Vec<usize> {
    let begin = Instant::now();
    let mut seen = BTreeSet::new();
    while seen.len() < count && begin.elapsed() < time {
        match from.read_up_to(2048) {
            Ok(packet) => seen.extend(parse(&packet).filter(|&(_, length)| length > 0)),
            Err(_) => thread::sleep(NAP),
        }
    }
    seen.into_iter().map(|(_, length)| length).collect()
}

fn main() {
    let (one, other) = (Machine::new(), Machine::new());
    let [near, far] = [(&one, "10.4.0.1"), (&other, "10.4.0.2")].map(|(machine, address)| {
        let tun = machine.on(|| Tunnel::nonblocking("tun0", IFF_TUN | IFF_NO_PI));
        machine.address("tun0", &format!("{address}/24"));
        machine.raise("tun0");
        tun
    });
    let listener = must(other.on(|| TcpListener::bind("10.4.0.2:0")), "a listener");
    let to = must(listener.local_addr(), "an address");
    let mut sender = thread::scope(|scope| {
        let connected = scope.spawn(|| must(one.on(|| TcpStream::connect(to)), "a connection"));
        while !connected.is_finished() {
            for (from, to) in [(&near, &far), (&far, &near)] {
                if let Ok(packet) = from.read_up_to(2048) {
                    let _ = to.write(&packet);
                }
            }
            thread::sleep(NAP);
        }
        connected.join().unwrap_or_else(|_| fail("no connection"))
    });
    // From here on nothing arrives, so nothing is acknowledged.
    must(sender.write_all(&[7; LENGTH]), "a write");
    let sent = segments(&near, 4, Duration::from_secs(5));
    if sent != [FULL, FULL, FULL, 100] {
        fail(format!("segments of the first write: {sent:?}"));
    }
    must(sender.write_all(&[7; LENGTH]), "a write");
    // Those of the first write may come again.
    let sent = segments(&near, 100, Duration::from_millis(500));
    if sent.iter().filter(|&&length| length < FULL).count() > 1 {
        fail(format!("segments of both writes: {sent:?}"));
    }
}
