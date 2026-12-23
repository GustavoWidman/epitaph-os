//! WireGuard tunnels between two machines: over IPv4 and IPv6, with
//! datagrams and streams of both, in the order they were sent, what does not
//! get through, and what a socket may have waiting.

use std::io::ErrorKind;
use std::net::UdpSocket;
use std::time::{Duration, Instant, SystemTime};

use cases::{fail, identity::expect, namespaces::must, net, wireguard::*};

const EHOSTUNREACH: i32 = 113;
const IP_RECVERR: i32 = 11;

fn traffic(near: &End, far: &End) {
    near.reaches(far, "10.8.0.2");
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    let (here, there) = (near.only_peer(), far.only_peer());
    for peer in [&here, &there] {
        let ago = now.as_secs().abs_diff(peer.last_handshake);
        expect(ago < 60, true, "the time of the handshake");
    }
    let known = there.endpoint.map(|at| at.port());
    expect(known, Some(PORT), "where the far end heard the near one");
    near.reaches(far, "fd08::2");
    far.reaches(near, "10.8.0.1");
    near.machine.streams(&far.machine, "10.8.0.2", 6_000_000);
    far.machine.streams(&near.machine, "fd08::1", 6_000_000);
    let (here, there) = (near.only_peer(), far.only_peer());
    expect(here.sent > 6_000_000, true, "bytes sent");
    expect(here.received > 6_000_000, true, "bytes received");
    expect(there.received > 6_000_000, true, "bytes that came");
}

/// Sends datagrams with numbers as fast as it goes. Some may be lost, but
/// none may overtake another.
fn order(near: &End, far: &End) {
    let bind = |end: &End| end.machine.on(|| UdpSocket::bind("0.0.0.0:0"));
    let (here, there) = (must(bind(near), "a socket"), must(bind(far), "a socket"));
    let port = there.local_addr().unwrap().port();
    must(here.connect(("10.8.0.2", port)), "connect");
    must(
        there.set_read_timeout(Some(Duration::from_millis(500))),
        "a timeout",
    );
    let sender = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_millis(1000);
        let mut data = [0; 1200];
        let mut number = 0u64;
        while Instant::now() < until {
            number += 1;
            data[..8].copy_from_slice(&number.to_ne_bytes());
            let _ = here.send(&data[..8 + number as usize % 1192]);
        }
        number
    });
    let (mut last, mut came) = (0, 0);
    let mut data = [0; 1500];
    loop {
        match there.recv(&mut data) {
            Ok(_) => {
                let number = u64::from_ne_bytes(data[..8].try_into().unwrap());
                if number <= last {
                    fail(format!("datagram {number} came after {last}"));
                }
                (last, came) = (number, came + 1);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => break,
            Err(error) => fail(format!("recv: {error}")),
        }
    }
    let sent = sender.join().unwrap();
    expect(came > 100, true, &format!("{came} of {sent} came"));
}

/// Sends faster than the wire is. What waits there counts as the socket's, so
/// it waits for room and nothing is lost, whatever the buffers in between.
fn slowly(near: &End, far: &End) {
    const COUNT: usize = 400;
    let bind = |end: &End| end.machine.on(|| UdpSocket::bind("0.0.0.0:0"));
    let (here, there) = (must(bind(near), "a socket"), must(bind(far), "a socket"));
    let port = there.local_addr().unwrap().port();
    must(here.connect(("10.8.0.2", port)), "connect");
    must(
        there.set_read_timeout(Some(Duration::from_secs(20))),
        "a timeout",
    );
    near.machine.slow_down("wire", 1_000_000, 1_000_000);
    let sender = std::thread::spawn(move || {
        let mut data = [0; 1000];
        for number in 0..COUNT {
            data[..8].copy_from_slice(&number.to_ne_bytes());
            must(here.send(&data), "send");
        }
    });
    let mut data = [0; 1000];
    for number in 0..COUNT {
        must(there.recv(&mut data), "a datagram");
        let came = usize::from_ne_bytes(data[..8].try_into().unwrap());
        expect(came, number, "the next datagram");
    }
    sender.join().unwrap();
}

/// What waits for a key takes nothing of its socket's send buffer: it may be
/// for ever, and the socket has others to send to.
fn to_nobody(near: &End) {
    near.befriend(&[6; 32], Some("10.7.0.9:5"), &["10.8.0.6/32"]);
    let socket = must(near.machine.on(|| UdpSocket::bind("0.0.0.0:0")), "a socket");
    must(socket.connect("10.8.0.6:9"), "connect");
    must(socket.set_nonblocking(true), "O_NONBLOCK");
    for _ in 0..400 {
        must(socket.send(&[0; 1400]), "a datagram that waits for a key");
    }
}

/// The error that a datagram to `address` brings back. Linux also has one of
/// the interface for who sends it.
fn refused(end: &End, address: &str) -> Option<i32> {
    let socket = must(end.machine.on(|| UdpSocket::bind("0.0.0.0:0")), "a socket");
    must(socket.connect((address, 9)), "connect");
    must(
        socket.set_read_timeout(Some(Duration::from_secs(1))),
        "a timeout",
    );
    must(
        net::set_opt(&socket, net::IPPROTO_IP, IP_RECVERR, &1i32),
        "a flag",
    );
    let _ = socket.send(b"anybody");
    socket.recv(&mut [0; 8]).err()?.raw_os_error()
}

fn what_does_not_get_through(near: &End, far: &End) {
    // An address that no peer has, and a peer that nobody has heard of.
    expect(
        refused(near, "10.8.0.9"),
        Some(EHOSTUNREACH),
        "nobody there",
    );
    near.befriend(&[5; 32], None, &["10.8.0.5/32"]);
    expect(
        refused(near, "10.8.0.5"),
        Some(EHOSTUNREACH),
        "nowhere to send",
    );
    near.control.remove_peer("wg0", &[5; 32]);

    // A source that the far end does not allow.
    near.machine.address("wg0", "10.8.0.77/24");
    let socket = near.machine.on(|| UdpSocket::bind("10.8.0.77:0"));
    let socket = must(socket, "a socket");
    let there = far.machine.on(|| UdpSocket::bind("10.8.0.2:0"));
    let there = must(there, "a socket");
    must(
        there.set_read_timeout(Some(Duration::from_millis(200))),
        "a timeout",
    );
    must(
        socket.send_to(b"stranger", there.local_addr().unwrap()),
        "send",
    );
    let came = there.recv(&mut [0; 16]).is_ok();
    expect(came, false, "a datagram from a strange address");
    near.reaches(far, "10.8.0.2");
}

fn main() {
    for v6 in [false, true] {
        let (near, far) = pair(v6);
        traffic(&near, &far);
        order(&near, &far);
        what_does_not_get_through(&near, &far);
        to_nobody(&near);
        slowly(&near, &far);
    }
    // Packets of the tunnel that are too large for the wire are cut there.
    let (near, far) = pair(false);
    near.machine.mtu("wg0", 4000);
    far.machine.mtu("wg0", 4000);
    near.machine.streams(&far.machine, "10.8.0.2", 1_000_000);
}
