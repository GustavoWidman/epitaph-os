//! A network namespace with hundreds of interfaces ends while a program
//! elsewhere makes and deletes one of its own over and over: that waits for a
//! few of the others to go, and not for all of them. Linux takes them all in
//! one go, and on a single CPU the program waits for that as well, so there
//! the test only shows the share.

use std::thread::available_parallelism;
use std::time::{Duration, Instant};

use cases::identity::expect;
use cases::netlink::IFLA_IFNAME;
use cases::networks::*;
use cases::turns::is_epitaph;

const VLAN_ID: u16 = 1;
/// The interfaces that go.
const MANY: u16 = 300;
/// The part of the whole time that one step of the program may take.
const PART: u32 = 8;
/// The machine may be busy with something else at the wrong time.
const TRIES: usize = 5;

/// Makes interface `name` on `machine`, joined with `other_name` on `other`.
fn pair(machine: &Machine, name: &str, other: &Machine, other_name: &str) {
    let there = other.fd().to_ne_bytes();
    let end = nest(&[
        (IFLA_IFNAME, other_name.as_bytes()),
        (IFLA_NET_NS_FD, &there),
    ]);
    let end = [&link_body(0, 0, 0)[..], &end].concat();
    let made = machine.add("veth", name, &[(VETH_PEER, &end)], &[]);
    expect(made, 0, "a pair of interfaces");
}

/// Interfaces that stand on nothing.
fn beside(machine: &Machine) {
    for number in 0..MANY {
        let name = format!("b{number}");
        expect(machine.add("bridge", &name, &[], &[]), 0, "a bridge");
    }
}

/// VLANs of one interface.
fn above(machine: &Machine) {
    pair(machine, "low", machine, "peer");
    let low = machine.index("low").to_ne_bytes();
    for id in 1..=MANY {
        let data = [(VLAN_ID, &id.to_ne_bytes()[..])];
        let name = format!("v{id}");
        let made = machine.add("vlan", &name, &data, &[(IFLA_LINK, &low)]);
        expect(made, 0, "a VLAN");
    }
}

/// The ports of one bridge.
fn ports(machine: &Machine) {
    expect(machine.add("bridge", "bridge", &[], &[]), 0, "a bridge");
    for number in 0..MANY / 2 {
        let (one, other) = (format!("p{number}"), format!("q{number}"));
        pair(machine, &one, machine, &other);
        expect(machine.enslave(&one, "bridge"), 0, "a port");
    }
}

/// How long the interfaces that `fill` makes took to go, and the longest
/// step of a program that made and deleted its own meanwhile.
fn race(fill: fn(&Machine)) -> (Duration, Duration) {
    let (own, other) = (Machine::new(), Machine::new());
    fill(&other);
    // The last one made is the last to go.
    pair(&other, "last", &own, "sign");
    let start = Instant::now();
    drop(other);
    let mut longest = Duration::ZERO;
    let mut step = |step: &dyn Fn() -> i32, what: &str| {
        let start = Instant::now();
        expect(step(), 0, what);
        longest = longest.max(start.elapsed());
    };
    while own.names().iter().any(|name| name == "sign") {
        step(&|| own.add("bridge", "mine", &[], &[]), "a bridge");
        step(&|| own.remove("mine"), "no bridge");
    }
    (start.elapsed(), longest)
}

fn check(name: &str, fill: fn(&Machine)) {
    let cpus = available_parallelism().expect("the CPUs").get();
    let bound = is_epitaph() && cpus > 1;
    let quick = (0..if bound { TRIES } else { 1 }).any(|_| {
        let (whole, longest) = race(fill);
        println!("{name}: {longest:?} of {whole:?}");
        longest * PART < whole
    });
    expect(quick || !bound, true, name);
}

fn main() {
    check("beside", beside);
    check("above", above);
    check("ports", ports);
}
