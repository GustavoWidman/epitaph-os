//! What a user can do to the WireGuard tunnels of others, who is root in a
//! user namespace of their own: an interface with thousands of peers goes up
//! and down and is dumped all the time, and a tunnel is filled with datagrams.
//! On Epitaph the first interface also changes its key and gets messages that
//! start handshakes and mean nothing. A tunnel of root's shakes hands
//! meanwhile and gets its packets through. An interface that goes up and down
//! without end still takes requests.

use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use cases::{
    fail,
    identity::{become_user, expect, GROUP, USER},
    namespaces::*,
    net::IFF_UP,
    netlink::*,
    networks::*,
    raw::{call, Sys},
    sys,
    turns::is_epitaph,
    wireguard::*,
};

const PEERS: usize = 4000;
/// How many go into one request.
const SOME: usize = 400;
/// How often the user's interface goes up before root's tunnel is tried.
const ROUNDS: u32 = 3;
/// After what time no further key is tried. A message that is lost among all
/// the others is sent again after five seconds.
const ENOUGH: Duration = Duration::from_secs(2);
/// In what time a packet of root's gets through at the latest.
const PATIENCE: Duration = Duration::from_secs(30);
/// Two handshakes of one peer that start within this time look like one that
/// somebody repeats, and only the first is answered.
const SLOT: Duration = Duration::from_millis(25);
const PR_SET_PDEATHSIG: u64 = 1;
const PR_SET_DUMPABLE: u64 = 4;
const SIGKILL: i32 = 9;

/// How many peers an interface has that goes up and down without end. To tell
/// all of them takes Epitaph longer than a turn. Linux has a thread for each,
/// and gets as many as [`PEERS`], since 10000 leave none for this program.
const MANY_PEERS: usize = 20_000;
/// How many requests it answers meanwhile.
const REQUESTS: u32 = 5;

/// Gives interface `wg0` of `end` as many peers as `count`, with what `about`
/// says of each, whose number and key it gets.
fn add_peers(end: &End, count: usize, about: impl Fn(usize, &Key) -> Vec<u8>) {
    let peer = |n: usize| {
        let mut key = [9; 32];
        key[..8].copy_from_slice(&n.to_le_bytes());
        about(n, &key)
    };
    for from in (0..count).step_by(SOME) {
        let some: Vec<_> = (from..from + SOME).map(peer).collect();
        end.control.set("wg0", &[(device::PEERS, &list(&some))]);
    }
}

/// Gives it peers that it wants to shake hands with as soon as it is up.
fn invite(end: &End) {
    let at = endpoint("10.7.0.2:51820");
    let every = 1u16.to_ne_bytes();
    add_peers(end, PEERS, |n, key| {
        let allowed = allow_all(&[&format!("10.{}.{}.0/24", 100 + n / 256, n % 256)]);
        nest(&[
            (peer::PUBLIC_KEY, key),
            (peer::ENDPOINT, &at),
            (peer::KEEPALIVE_INTERVAL, &every),
            (peer::ALLOWED, &allowed),
        ])
    });
}

/// Sends datagrams through the tunnel for good.
fn fill(from: &End, to: &str) {
    let socket = must(from.machine.on(|| UdpSocket::bind("0.0.0.0:0")), "a socket");
    must(socket.connect(to), "connect");
    thread::spawn(move || loop {
        let _ = socket.send(&[0; 1400]);
    });
}

/// Sends messages that start handshakes, and mean nothing, for good.
fn start_handshakes(from: &End, to: &str) {
    let socket = must(from.machine.on(|| UdpSocket::bind("0.0.0.0:0")), "a socket");
    must(socket.connect(to), "connect");
    thread::spawn(move || {
        let mut message = [0; 148];
        for n in 0..=u64::MAX {
            message[0] = 1;
            message[4..12].copy_from_slice(&n.to_le_bytes());
            let _ = socket.send(&message);
        }
    });
}

/// Gives `wg0` another key all the time, which each of its peers has to
/// follow.
fn change_keys(control: Control) {
    thread::spawn(move || {
        for n in 0..=u32::MAX {
            let mut key = [3; 32];
            key[..4].copy_from_slice(&n.to_le_bytes());
            control.set("wg0", &[(device::PRIVATE_KEY, &key)]);
            thread::sleep(Duration::from_millis(5));
        }
    });
}

/// Does all of that until the process ends, and gives a turn when enough has
/// happened.
fn crowd(turn: &Turn) {
    let ((near, far), (other, another)) = (pair(false), pair(false));
    invite(&near);
    fill(&other, "10.8.0.2:9");
    fill(&another, "10.8.0.1:9");

    // Linux passes the rest, but with either of these on top no handshake of
    // another interface ends within ten seconds.
    if is_epitaph() {
        start_handshakes(&far, "10.7.0.1:51820");
        change_keys(Control::new(&near.machine));
    }
    let control = Control::new(&near.machine);
    thread::spawn(move || loop {
        control.messages("wg0");
    });

    static ROUND: AtomicU32 = AtomicU32::new(0);
    let index = near.machine.index("wg0");
    let machine = near.machine;
    thread::spawn(move || loop {
        for flags in [0, IFF_UP] {
            let body = link_body(index, flags, IFF_UP);
            expect(machine.ask(RTM_NEWLINK, 0, &body, &[]), 0, "a turn");
        }
        let round = ROUND.fetch_add(1, Ordering::Relaxed);
        thread::sleep(Duration::from_millis(u64::from(round % 3) * 40));
    });
    eventually("some rounds", || ROUND.load(Ordering::Relaxed) >= ROUNDS);
    turn.give();
    loop {
        thread::park();
    }
}

/// Fails unless a datagram gets from one end to the other in time.
fn reaches(near: &End, far: &End, what: &str) {
    let came = near.machine.reaches(&far.machine, "10.8.0.2", PATIENCE);
    expect(came, true, what);
}

/// Fails unless an interface answers requests while it goes up and down
/// faster than all of its peers can follow.
fn answers_while_it_turns() {
    let (near, _far) = pair(false);
    let count = if is_epitaph() { MANY_PEERS } else { PEERS };
    add_peers(&near, count, |_, key| nest(&[(peer::PUBLIC_KEY, key)]));
    let control = Control::new(&near.machine);
    let index = near.machine.index("wg0");
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let turning = thread::spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            for flags in [0, IFF_UP] {
                let body = link_body(index, flags, IFF_UP);
                expect(near.machine.ask(RTM_NEWLINK, 0, &body, &[]), 0, "a turn");
            }
        }
    });
    // One that never ends would keep whoever waits for it.
    let (answered, answers) = mpsc::channel();
    thread::spawn(move || {
        for mark in 1..=REQUESTS {
            control.set("wg0", &[(device::FWMARK, &mark.to_ne_bytes())]);
            let _ = answered.send(mark);
        }
    });
    for mark in 1..=REQUESTS {
        expect(answers.recv_timeout(PATIENCE), Ok(mark), "an answer");
    }
    stop.store(true, Ordering::Relaxed);
    must(turning.join().map_err(|_| "it panicked"), "the turns");
}

fn main() {
    answers_while_it_turns();
    let (near, far) = pair(false);
    let (here, there) = turns();
    let child = sys::spawn(|| {
        become_user(USER, GROUP, &[]);
        must(
            call(Sys::prctl, [PR_SET_PDEATHSIG, SIGKILL as u64]),
            "prctl",
        );
        // Its files in /proc are the user's own.
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "prctl");
        // To make machines it goes back to a network that is its own, too.
        must(unshare(CLONE_NEWUSER | CLONE_NEWNET), "unshare");
        map_to_root(USER, GROUP);
        crowd(&there);
        0
    });
    here.take();
    let start = Instant::now();
    for nth in 0..5 {
        if nth > 0 && start.elapsed() > ENOUGH {
            break;
        }
        near.control.remove_peer("wg0", &far.key);
        thread::sleep(SLOT);
        near.befriend(&far.key, Some("10.7.0.2:51820"), &["10.8.0.2/32"]);
        reaches(&near, &far, "a packet with a new key");
    }
    for _ in 0..20 {
        reaches(&near, &far, "a packet");
    }
    // SAFETY: the call takes no pointer.
    unsafe { sys::kill(child, SIGKILL) };
    if sys::exit_code(sys::wait(child)).is_some() {
        fail("the user's process ended by itself");
    }
}
