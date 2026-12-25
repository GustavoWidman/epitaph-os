//! WireGuard tunnels while things change: an end that begins anew, one that
//! moves, keys and ports that are replaced under traffic, and peers and
//! interfaces that go while packets are on their way.

use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use cases::{
    identity::expect, namespaces::must, netlink::*, networks::*, turns::is_epitaph, wireguard::*,
};

/// Two handshakes of one peer that start within this time look like one that
/// somebody repeats, and only the first is answered.
const SLOT: Duration = Duration::from_millis(25);

/// A datagram each way again and again, from a thread of its own.
struct Traffic {
    stop: Arc<AtomicBool>,
    /// The number that datagrams say from here on.
    turn: Arc<AtomicU64>,
    /// How many came that said the number of their time.
    came: Arc<AtomicU64>,
    threads: Vec<JoinHandle<()>>,
}

impl Traffic {
    fn new(near: &End, far: &End) -> Traffic {
        let stop = Arc::new(AtomicBool::new(false));
        let [turn, came] = [(); 2].map(|()| Arc::new(AtomicU64::new(0)));
        let bind = |end: &End, at: &str| must(end.machine.on(|| UdpSocket::bind(at)), "a socket");
        let (here, there) = (bind(near, "10.8.0.1:7"), bind(far, "10.8.0.2:7"));
        must(here.connect("10.8.0.2:7"), "connect");
        must(there.connect("10.8.0.1:7"), "connect");
        let threads = [here, there].map(|socket| {
            let (stop, turn, came) = (stop.clone(), turn.clone(), came.clone());
            must(socket.set_nonblocking(true), "a flag");
            std::thread::spawn(move || {
                let mut data = [0; 1400];
                let number = || turn.load(Ordering::Relaxed).to_ne_bytes();
                while !stop.load(Ordering::Relaxed) {
                    data[..8].copy_from_slice(&number());
                    for _ in 0..32 {
                        let _ = socket.send(&data);
                    }
                    while socket.recv(&mut data).is_ok() {
                        if data[..8] == number() {
                            came.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    std::thread::yield_now();
                }
            })
        });
        Traffic {
            stop,
            turn,
            came,
            threads: threads.into(),
        }
    }

    /// Waits until datagrams came that left after the call. Others may wait at
    /// a socket since before the last change, and say nothing of it.
    fn flows(&self, what: &str) {
        self.turn.fetch_add(1, Ordering::Relaxed);
        let before = self.came.load(Ordering::Relaxed);
        eventually(what, || self.came.load(Ordering::Relaxed) > before + 50);
    }

    fn end(self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads {
            thread.join().unwrap();
        }
    }
}

/// The far end is made anew and knows nothing of the keys. It speaks first,
/// so that nobody waits for a timer.
fn begins_anew(near: &End, far: &mut End) {
    near.reaches(far, "10.8.0.2");
    expect(far.machine.remove("wg0"), 0, "the interface removed");
    far.begin([2; 32], &["10.8.0.2/24", "fd08::2/64"]);
    far.befriend(&near.key, Some("10.7.0.1:51820"), &["10.8.0.1/32"]);
    far.reaches(near, "10.8.0.1");
    near.reaches(far, "10.8.0.2");
}

/// The near end has another address, and then another port. The far one
/// follows with the next packet.
fn moves(near: &End, far: &End) {
    let (address, length) = prefix("10.7.0.1/24");
    let (family, bytes) = octets(address);
    let body = ifaddrmsg(family, length, 0, near.machine.index("wire"));
    let gone = near
        .machine
        .ask(RTM_DELADDR, 0, &body, &[(IFA_LOCAL, &bytes)]);
    expect(gone, 0, "the address removed");
    near.machine.address("wire", "10.7.0.4/24");
    near.reaches(far, "10.8.0.2");
    let at = far.only_peer().endpoint.unwrap();
    expect(at.ip().to_string(), "10.7.0.4".into(), "where it is");
    far.reaches(near, "10.8.0.1");
    let port = 4444u16.to_ne_bytes();
    near.control.set("wg0", &[(device::LISTEN_PORT, &port)]);
    near.reaches(far, "10.8.0.2");
    let at = far.only_peer().endpoint.unwrap();
    expect(at.port(), 4444, "its new port");
    far.reaches(near, "10.8.0.1");
}

/// Both ends get other keys while packets flow.
fn other_keys(near: &mut End, far: &End) {
    let traffic = Traffic::new(near, far);
    traffic.flows("traffic");
    expect(
        near.machine.add("wireguard", "spare", &[], &[]),
        0,
        "another",
    );
    for n in 0..4u8 {
        let shared = [n + 50; 32];
        let secret = [(device::PRIVATE_KEY, &[n + 10; 32][..])];
        near.control.set("spare", &secret);
        let new = near.control.get("spare").public.unwrap();
        // The far end knows the key before the near one shows it: who speaks
        // to nobody waits for seconds until it does so again.
        let preshared = [(peer::PRESHARED_KEY, &shared[..])];
        far.control.peer("wg0", &new, &preshared);
        near.control.peer("wg0", &far.key, &preshared);
        far.befriend(&new, None, &["10.8.0.1/32", "fd08::1/128"]);
        near.control.set("wg0", &secret);
        far.control.remove_peer("wg0", &near.key);
        near.key = new;
        traffic.flows("traffic with another key");
        let peer = far.only_peer();
        expect((peer.key, peer.preshared), (near.key, shared), "the keys");
    }
    traffic.end();
}

/// Peers go and come back while packets of theirs are sealed and opened.
fn removed_peers(near: &End, far: &End) {
    let traffic = Traffic::new(near, far);
    let shared = near.only_peer().preshared;
    let (at, allowed) = (endpoint("10.7.0.2:51820"), allow_all(&["10.8.0.2/32"]));
    for _ in 0..20 {
        std::thread::sleep(SLOT);
        near.control.remove_peer("wg0", &far.key);
        expect(near.control.get("wg0").peers.len(), 0, "no peer");
        // All at once: a handshake that begins without the key they share
        // fails, and the next one is seconds away.
        let attributes = [
            (peer::PRESHARED_KEY, &shared[..]),
            (peer::ENDPOINT, &at),
            (peer::ALLOWED, &allowed),
        ];
        near.control.peer("wg0", &far.key, &attributes);
        traffic.flows("traffic with the peer that came back");
    }
    traffic.end();
}

/// So do interfaces.
fn removed_interfaces(near: &mut End, far: &mut End) {
    for round in 0..10 {
        for end in [&mut *near, &mut *far] {
            expect(end.machine.remove("wg0"), 0, "an interface removed");
        }
        near.begin([1; 32], &["10.8.0.1/24"]);
        far.begin([2; 32], &["10.8.0.2/24"]);
        near.befriend(&far.key, Some("10.7.0.2:51820"), &["10.8.0.2/32"]);
        far.befriend(&near.key, None, &["10.8.0.1/32"]);
        let traffic = Traffic::new(near, far);
        // Whoever has a packet to send speaks up, so both may at a time.
        traffic.flows("traffic");
        std::thread::sleep(SLOT + Duration::from_millis(round));
        let end = if round % 2 == 0 { &near } else { &far };
        end.machine.lower("wg0");
        end.machine.raise("wg0");
        traffic.flows("traffic after a break");
        traffic.end();
    }
}

/// A peer whose own allowed IPs hold the address that it is at: what is
/// sealed must not go into the tunnel again. Linux sends it round until the
/// peer is elsewhere.
fn leads_into_itself(near: &End, far: &End) {
    // Once these got through, so did all that was sent before. Any of it that
    // comes later says where the far end is.
    near.reaches(far, "10.8.0.2");
    far.reaches(near, "10.8.0.1");
    let whole = allow_all(&["0.0.0.0/0"]);
    near.control
        .peer("wg0", &far.key, &[(peer::ALLOWED, &whole)]);
    near.machine.address("wg0", "192.0.2.1/24");
    let at = endpoint("192.0.2.9:51820");
    near.control.peer("wg0", &far.key, &[(peer::ENDPOINT, &at)]);
    let socket = near.machine.on(|| UdpSocket::bind("0.0.0.0:0"));
    let socket = must(socket, "a socket");
    let before = near.only_peer().sent;
    let _ = socket.send_to(&[0; 1000], "192.0.2.9:9");
    std::thread::sleep(Duration::from_millis(100));
    let sent = near.only_peer().sent - before;
    if is_epitaph() {
        expect(sent, 0, "what it sent");
    }
    let back = endpoint("10.7.0.2:51820");
    near.control
        .peer("wg0", &far.key, &[(peer::ENDPOINT, &back)]);
    near.reaches(far, "10.8.0.2");
}

fn main() {
    let (near, mut far) = pair(false);
    begins_anew(&near, &mut far);
    moves(&near, &far);
    let (mut near, mut far) = pair(false);
    other_keys(&mut near, &far);
    removed_peers(&near, &far);
    leads_into_itself(&near, &far);
    removed_interfaces(&mut near, &mut far);
}
