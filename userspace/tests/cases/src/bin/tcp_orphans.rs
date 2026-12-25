//! Connections that no program has any more, whose peer does not acknowledge
//! the end: they try again only so often, and the machine has only so many.

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::ops::RangeInclusive;
use std::thread::{scope, sleep};
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::networks::*;
use cases::raw::EINVAL;
use cases::tcp_peer::*;
use cases::turns::is_epitaph;
use cases::{cpu, fail};

const LIMIT: &str = "/proc/sys/net/ipv4/tcp_max_orphans";
const RETRIES: &str = "ipv4/tcp_orphan_retries";
const RESETS: &str = "TCPAbortOnMemory";

/// How many connections without a program the machine may have besides those
/// of this case.
#[derive(Clone, Copy)]
struct Others(usize);

impl Others {
    /// Epitaph ends the connections of a namespace with it. Linux has them for
    /// up to two minutes, until they would try again, so some of the cases
    /// before may be there and go at any time.
    fn now(machine: &Machine) -> Others {
        if is_epitaph() {
            eventually("those of others are gone", || orphans(machine) == 0);
            return Others(0);
        }
        Others(orphans(machine))
    }

    /// How many the machine may have with `count` of this case.
    fn with(self, count: usize) -> RangeInclusive<usize> {
        count..=count + self.0
    }

    fn are_alone(self, machine: &Machine) -> bool {
        self.with(0).contains(&orphans(machine))
    }

    fn expect(self, count: usize, machine: &Machine, what: &str) {
        let all = orphans(machine);
        if !self.with(count).contains(&all) {
            fail(format!("{what}: {all}, want {count} beside {}", self.0));
        }
    }
}

fn main() {
    let limit: usize = must(read(LIMIT).trim().parse(), "a number");
    let info = read("/proc/meminfo");
    let total = info.split_whitespace().nth(1).expect("MemTotal");
    let total: usize = must(total.parse(), "a number");
    // One for each 256 KiB, up to a power of two.
    let places = (total / 128).next_power_of_two().min(512 << 10);
    expect(limit, places / 2, LIMIT);

    let scene = Scene::default();
    let others = Others::now(&scene.machine);
    retries(&scene);
    count(&scene, others);
    past_the_limit(&scene, others, limit);
    namespace(scene, others);
}

fn read(path: &str) -> String {
    must(fs::read_to_string(path), path)
}

/// Linux compares the limit with a count that it takes every 100 ms, but only
/// on a CPU that has something to do. So all of them have for a while.
fn until_counted() {
    let until = Instant::now() + Duration::from_millis(250);
    let busy = |cpu| {
        move || {
            cpu::pin(cpu);
            while Instant::now() < until {
                std::hint::spin_loop();
            }
        }
    };
    scope(|scope| {
        for cpu in cpu::usable() {
            scope.spawn(busy(cpu));
        }
    });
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
fn count(scene: &Scene, others: Others) {
    let listener = scene.listen();
    let mut all: Vec<_> = (10..20)
        .map(|port| left(scene, &listener, port, port % 2 == 0))
        .collect();
    others.expect(10, &scene.machine, "all count");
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
    eventually("none is left", || others.are_alone(&scene.machine));
    // One that waits to be accepted is no orphan, and is reset with its
    // listener.
    let waits = scene.greet(20);
    drop(listener);
    waits.expect(RST | ACK, "a connection that nobody accepted");
    eventually("none came", || others.are_alone(&scene.machine));
}

fn past_the_limit(scene: &Scene, others: Others, limit: usize) {
    let resets = || tcp_count(&scene.machine, RESETS);
    let listener = scene.listen();
    expect(resets(), 0, RESETS);
    let first = left(scene, &listener, 30, false);
    first.expect(FIN | ACK, "the end");
    until_counted();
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
    others.expect(0, &scene.machine, "what is left");
    // There is room again.
    must(fs::write(LIMIT, (others.0 + 1).to_string()), LIMIT);
    until_counted();
    let third = left(scene, &listener, 32, false);
    third.expect(FIN | ACK, "the end");
    until_counted();
    assert!(third.listed().is_some(), "the one that has room");
    expect(resets(), 2, RESETS);
    must(fs::write(LIMIT, limit.to_string()), LIMIT);
    third.say(RST | ACK, third.seq, third.stamp, &[]);
    third.is_gone("one that the peer reset");
}

/// The limit is that of the machine, and what a network namespace had is gone
/// with it.
fn namespace(scene: Scene, others: Others) {
    let other = Machine::new();
    assert!(other.on(|| fs::write(LIMIT, "5")).is_err(), "a limit there");
    let listener = scene.listen();
    for port in 40..45 {
        left(&scene, &listener, port, true);
    }
    others.expect(5, &other, "those that another namespace sees");
    scene.machine.set(RETRIES, 1);
    drop(listener);
    drop(scene);
    eventually("the end of the namespace", || others.are_alone(&other));
}
