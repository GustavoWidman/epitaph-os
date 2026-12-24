//! Connections that no program has any more, whose peer does not acknowledge
//! the end: they try again only so often, and the machine has only so many.

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::networks::*;
use cases::raw::EINVAL;
use cases::tcp_peer::*;

const LIMIT: &str = "/proc/sys/net/ipv4/tcp_max_orphans";
const RETRIES: &str = "ipv4/tcp_orphan_retries";
const RESETS: &str = "TCPAbortOnMemory";
/// Linux compares a count with the limit that is up to 100 ms old.
const COUNTED: Duration = Duration::from_millis(250);

fn main() {
    let limit: usize = must(read(LIMIT).trim().parse(), "a number");
    let info = read("/proc/meminfo");
    let total = info.split_whitespace().nth(1).expect("MemTotal");
    let total: usize = must(total.parse(), "a number");
    // One for each 256 KiB, up to a power of two.
    let places = (total / 128).next_power_of_two().min(512 << 10);
    expect(limit, places / 2, LIMIT);

    let scene = Scene::default();
    // Those of other programs end when they would try again. The runner ends a
    // case that takes 20 s, and the limit would stay for all that follow.
    must(fs::write(LIMIT, "0"), LIMIT);
    let until = Instant::now() + Duration::from_secs(10);
    while orphans(&scene.machine) > 0 && Instant::now() < until {
        sleep(Duration::from_millis(100));
    }
    must(fs::write(LIMIT, limit.to_string()), LIMIT);
    expect(orphans(&scene.machine), 0, "connections without a program");
    sleep(COUNTED);
    retries(&scene);
    count(&scene);
    past_the_limit(&scene, limit);
    namespace(scene);
}

fn read(path: &str) -> String {
    must(fs::read_to_string(path), path)
}

/// How many the machine has.
fn orphans(machine: &Machine) -> usize {
    let text = machine.on(|| read("/proc/thread-self/net/sockstat"));
    let mut words = text.split_whitespace().skip_while(|word| *word != "orphan");
    must(words.nth(1).expect("a count").parse(), "a number")
}

/// A connection that its program closed with data on its way, or without any,
/// and whose peer says nothing.
fn left<'a>(scene: &'a Scene, listener: &TcpListener, port: u16, data: bool) -> Peer<'a> {
    let (peer, mut stream) = scene.connect(listener, port);
    if data {
        must(stream.write_all(b"data"), "write");
    }
    drop(stream);
    peer
}

fn retries(scene: &Scene) {
    let machine = &scene.machine;
    expect(&machine.get(RETRIES)[..], "0", RETRIES);
    let path = format!("/proc/sys/net/{RETRIES}");
    for wrong in ["-1", "256"] {
        let error = machine.on(|| fs::write(&path, wrong)).unwrap_err();
        expect(error.raw_os_error(), Some(EINVAL), wrong);
    }
    let listener = scene.listen();
    let (kept, mut stream) = scene.connect(&listener, 1);
    must(stream.write_all(b"data"), "write");
    let two = [(2, true), (3, false)].map(|(port, data)| left(scene, &listener, port, data));
    // They go on for more than a minute.
    sleep(Duration::from_secs(2));
    for peer in &two {
        assert!(peer.listed().is_some(), "eight tries take longer");
    }
    // The next try is the last.
    machine.set(RETRIES, 1);
    for peer in &two {
        peer.is_gone("a connection after its tries");
    }
    assert!(kept.listed().is_some(), "one that a program has");
    machine.set(RETRIES, 0);
    kept.say(RST | ACK, kept.seq, kept.stamp, &[]);
    kept.is_gone("one that the peer reset");
}

/// Every way for a connection to end takes it from the count.
fn count(scene: &Scene) {
    let listener = scene.listen();
    let mut all: Vec<_> = (10..20)
        .map(|port| left(scene, &listener, port, port % 2 == 0))
        .collect();
    expect(orphans(&scene.machine), 10, "all count");
    // Its own reset, the peer's, the acknowledgment of the end, the peer's end
    // before that.
    for (index, peer) in all.iter_mut().enumerate() {
        let sent = if index % 2 == 0 { 4 } else { 0 };
        let end = peer.ack.wrapping_add(sent + 1);
        match index / 2 {
            0 => peer.say(ACK, peer.seq, peer.stamp, b"more"),
            1 => peer.say(RST | ACK, peer.seq, peer.stamp, &[]),
            2 => {
                peer.ack = end;
                peer.say(ACK, peer.seq, peer.stamp, &[]);
            }
            _ => {
                peer.say(FIN | ACK, peer.seq, peer.stamp, &[]);
                peer.seq += 1;
                peer.ack = end;
                peer.say(ACK, peer.seq, peer.stamp, &[]);
            }
        }
    }
    eventually("none is left", || orphans(&scene.machine) == 0);
    // One that waits to be accepted is no orphan, and is reset with its
    // listener.
    let waits = scene.greet(20);
    drop(listener);
    waits.expect(RST | ACK, "a connection that nobody accepted");
    eventually("none came", || orphans(&scene.machine) == 0);
}

fn past_the_limit(scene: &Scene, limit: usize) {
    let resets = || tcp_count(&scene.machine, RESETS);
    let listener = scene.listen();
    expect(resets(), 0, RESETS);
    let first = left(scene, &listener, 30, false);
    first.expect(FIN | ACK, "the end");
    sleep(COUNTED);
    expect(resets(), 0, "resets short of the limit");
    must(fs::write(LIMIT, "0"), LIMIT);
    // The one that is closed is reset, and not first when it would try again.
    let second = left(scene, &listener, 31, false);
    assert!(second.listed().is_none(), "nothing is left of it");
    second.expect(FIN | ACK, "the end");
    let reset = second.expect(RST | ACK, "a reset right after");
    expect(reset.seq, second.ack.wrapping_add(1), "where the reset is");
    // The one before is reset when it would try again.
    first.is_gone("the first");
    expect(resets(), 2, RESETS);
    expect(orphans(&scene.machine), 0, "what is left");
    // There is room again.
    must(fs::write(LIMIT, "1"), LIMIT);
    sleep(COUNTED);
    let third = left(scene, &listener, 32, false);
    third.expect(FIN | ACK, "the end");
    sleep(COUNTED);
    assert!(third.listed().is_some(), "the one that has room");
    expect(resets(), 2, RESETS);
    must(fs::write(LIMIT, limit.to_string()), LIMIT);
    third.say(RST | ACK, third.seq, third.stamp, &[]);
    third.is_gone("one that the peer reset");
}

/// The limit is that of the machine, and what a network namespace had is gone
/// with it.
fn namespace(scene: Scene) {
    let other = Machine::new();
    assert!(other.on(|| fs::write(LIMIT, "5")).is_err(), "a limit there");
    let listener = scene.listen();
    for port in 40..45 {
        left(&scene, &listener, port, true);
    }
    expect(orphans(&other), 5, "those that another namespace sees");
    scene.machine.set(RETRIES, 1);
    drop(listener);
    drop(scene);
    eventually("the end of the namespace", || orphans(&other) == 0);
}
