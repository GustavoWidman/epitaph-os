//! A network namespace with hundreds of interfaces ends, or an interface with
//! hundreds on it is deleted, while a program elsewhere makes and deletes one
//! of its own over and over: that waits for a few of the others to go, and not
//! for all of them. Linux takes them all in one go, and on a single CPU the
//! program waits for that as well, so there the test only shows the share.

use std::thread::{available_parallelism, scope};
use std::time::{Duration, Instant};

use cases::identity::expect;
use cases::netlink::IFLA_IFNAME;
use cases::networks::*;
use cases::turns::is_epitaph;

const VLAN_ID: u16 = 1;
/// The bridges that go, or the ends of the ports of one.
const MANY: u16 = 1000;
/// The namespaces with one interface each.
const FAR: u16 = 300;
/// Those that stand on one, of which many go at once.
const PILE: u16 = 1200;
/// The part of the whole time that one step of the program may take.
const PART: u32 = 8;
/// A busy host may keep a CPU from the program for as long as this, which is a
/// large part of the time that an optimized kernel needs for all of them.
const SHORT: Duration = Duration::from_millis(2);
/// The machine may be busy with something else at the wrong time.
const TRIES: usize = 10;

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
    for id in 1..=PILE {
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

/// How long it took until all was `gone`, and the longest step of a program
/// that made and deleted an interface on `own` meanwhile.
fn race(own: &Machine, mut gone: impl FnMut() -> bool) -> (Duration, Duration) {
    let start = Instant::now();
    let mut longest = Duration::ZERO;
    let mut step = |step: &dyn Fn() -> i32, what: &str| {
        let start = Instant::now();
        expect(step(), 0, what);
        longest = longest.max(start.elapsed());
    };
    while !gone() {
        step(&|| own.add("bridge", "mine", &[], &[]), "a bridge");
        step(&|| own.remove("mine"), "no bridge");
    }
    (start.elapsed(), longest)
}

/// The namespace ends that has the interfaces that `fill` makes.
fn ended(fill: fn(&Machine)) -> (Duration, Duration) {
    let (own, other) = (Machine::new(), Machine::new());
    fill(&other);
    // The last one made is the last to go.
    pair(&other, "last", &own, "sign");
    drop(other);
    race(&own, || !own.names().iter().any(|name| name == "sign"))
}

/// The interface below the others is deleted.
fn deleted(fill: fn(&Machine)) -> (Duration, Duration) {
    let (own, other) = (Machine::new(), Machine::new());
    fill(&other);
    scope(|scope| {
        let deletes = scope.spawn(|| expect(other.remove("low"), 0, "a pile that goes"));
        race(&own, || deletes.is_finished())
    })
}

/// VLANs of one interface that are each in a namespace of their own go with
/// the other end of its `veth`.
fn scattered() {
    let machine = Machine::new();
    pair(&machine, "low", &machine, "peer");
    let low = machine.index("low").to_ne_bytes();
    let others: Vec<_> = (1..=FAR)
        .map(|id| {
            let other = Machine::new();
            let there = other.fd().to_ne_bytes();
            let data = [(VLAN_ID, &id.to_ne_bytes()[..])];
            let on = [(IFLA_LINK, &low[..]), (IFLA_NET_NS_FD, &there)];
            expect(machine.add("vlan", "vlan", &data, &on), 0, "a VLAN");
            other
        })
        .collect();
    let has_vlan = |other: &Machine| other.names().iter().any(|name| name == "vlan");
    expect(others.iter().all(has_vlan), true, "a VLAN in each");
    expect(machine.remove("peer"), 0, "a pile that goes");
    expect(others.iter().any(has_vlan), false, "a VLAN that stays");
}

fn check(name: &str, go: impl Fn() -> (Duration, Duration)) {
    let cpus = available_parallelism().expect("the CPUs").get();
    let bound = is_epitaph() && cpus > 1;
    let quick = (0..if bound { TRIES } else { 1 }).any(|_| {
        let (whole, longest) = go();
        println!("{name}: {longest:?} of {whole:?}");
        longest < SHORT || longest * PART < whole
    });
    expect(quick || !bound, true, name);
}

fn main() {
    check("beside", || ended(beside));
    check("above", || ended(above));
    check("ports", || ended(ports));
    check("deleted", || deleted(above));
    scattered();
}
