//! A network namespace with hundreds of interfaces ends, or an interface with
//! hundreds on it is deleted, while a program elsewhere makes and deletes one
//! of its own over and over: that waits for a few of the others to go, and not
//! for all of them. After each step the program looks how many are left, and
//! counts how often there are fewer. How long the steps took would say as much
//! of a busy host as of the kernel. Linux takes all in one go, and on a single
//! CPU the program waits for that as well, so there the test only shows the
//! number.

use std::collections::VecDeque;
use std::thread::scope;

use cases::cpu;
use cases::identity::expect;
use cases::netlink::{self, link_of, IFLA_IFNAME};
use cases::networks::*;
use cases::turns::is_epitaph;

const VLAN_ID: u16 = 1;
/// The bridges that go, or the ports of one.
const MANY: u16 = 1000;
/// The namespaces with one interface each.
const FAR: u16 = 300;
/// Those that stand on one, of which many go at once.
const PILE: u16 = 1200;
/// One of so many is where the program sees whether it is left.
const SIGN: u16 = 20;
/// In how many parts the program sees them go at the least. The ports of a
/// bridge go in 16, and the others in more.
const PARTS: usize = 4;
/// The host may keep the program from its CPU while several parts go.
const TRIES: usize = 10;

/// Makes interface `name` on `machine` with the attributes `more`, joined with
/// `other_name` on `other`.
fn pair(machine: &Machine, name: &str, more: &[(u16, &[u8])], other: &Machine, other_name: &str) {
    let there = other.fd().to_ne_bytes();
    let end = nest(&[
        (IFLA_IFNAME, other_name.as_bytes()),
        (IFLA_NET_NS_FD, &there),
    ]);
    let end = [&link_body(0, 0, 0)[..], &end].concat();
    let made = machine.add("veth", name, &[(VETH_PEER, &end)], more);
    expect(made, 0, "a pair of interfaces");
}

/// Makes VLAN `id` of interface `low` of `machine`, as `name` on `there`.
fn vlan(machine: &Machine, low: i32, id: u16, there: &Machine, name: &str) {
    let (low, there) = (low.to_ne_bytes(), there.fd().to_ne_bytes());
    let data = [(VLAN_ID, &id.to_ne_bytes()[..])];
    let on = [(IFLA_LINK, &low[..]), (IFLA_NET_NS_FD, &there)];
    expect(machine.add("vlan", name, &data, &on), 0, "a VLAN");
}

/// Interfaces that stand on nothing. Some are joined with one on `own`.
fn beside(machine: &Machine, own: &Machine) {
    for number in 0..MANY {
        let name = format!("v{number}");
        if number % SIGN == 0 {
            pair(machine, &name, &[], own, &name);
        } else {
            expect(machine.add("bridge", &name, &[], &[]), 0, "a bridge");
        }
    }
}

/// VLANs of one interface, some of them on `own`.
fn above(machine: &Machine, own: &Machine) {
    pair(machine, "low", &[], machine, "peer");
    let low = machine.index("low");
    for id in 1..=PILE {
        let there = if id % SIGN == 0 { own } else { machine };
        vlan(machine, low, id, there, &format!("v{id}"));
    }
}

/// How many of those that go are left on `own`.
fn signs(own: &Machine) -> usize {
    let names = own.names();
    names.iter().filter(|name| name.starts_with('v')).count()
}

/// How often fewer are `left` after a step of a program that makes and deletes
/// an interface on `own`, until none is.
fn parts(own: &Machine, mut left: impl FnMut() -> usize) -> usize {
    let mut parts = 0;
    let mut before = left();
    for is_there in [false, true].into_iter().cycle() {
        let (error, what) = match is_there {
            false => (own.add("bridge", "mine", &[], &[]), "a bridge"),
            true => (own.remove("mine"), "no bridge"),
        };
        expect(error, 0, what);
        let after = left();
        if after == 0 {
            break;
        }
        parts += usize::from(after < before);
        before = after;
    }
    parts
}

/// The namespace ends that has the interfaces that `fill` makes.
fn ended(fill: fn(&Machine, &Machine)) -> usize {
    let (own, other) = (Machine::new(), Machine::new());
    fill(&other, &own);
    drop(other);
    parts(&own, || signs(&own))
}

/// Interface `name` of `other` is deleted by a thread on `cpu`.
fn deleted(
    own: &Machine,
    other: &Machine,
    name: &str,
    cpu: usize,
    left: impl FnMut() -> usize,
) -> usize {
    scope(|scope| {
        scope.spawn(|| {
            cpu::pin(cpu);
            expect(other.remove(name), 0, "an interface that goes");
        });
        parts(own, left)
    })
}

/// The interface below the others is deleted.
fn below(cpu: usize) -> usize {
    let (own, other) = (Machine::new(), Machine::new());
    above(&other, &own);
    deleted(&own, &other, "low", cpu, || signs(&own))
}

/// A bridge is deleted. Its ports leave it in the order in which they came.
fn ports(cpu: usize) -> usize {
    let (own, other) = (Machine::new(), Machine::new());
    expect(other.add("bridge", "bridge", &[], &[]), 0, "a bridge");
    let bridge = other.index("bridge").to_ne_bytes();
    let mut some = VecDeque::new();
    for number in (0..MANY).step_by(2) {
        let [one, two] = [number, number + 1].map(|number| format!("p{number}"));
        pair(&other, &one, &[(IFLA_MASTER, &bridge)], &other, &two);
        expect(other.enslave(&two, "bridge"), 0, "a port");
        if number % SIGN == 0 {
            some.push_back(other.index(&one));
        }
    }
    let netlink = other.on(|| netlink::open(0));
    let is_port = |port: i32| link_of(&netlink, port, 8).attr(16, IFLA_MASTER).is_some();
    deleted(&own, &other, "bridge", cpu, || {
        while some.front().is_some_and(|port| !is_port(*port)) {
            some.pop_front();
        }
        some.len()
    })
}

/// VLANs of one interface that are each in a namespace of their own go with
/// the other end of its `veth`.
fn scattered() {
    let machine = Machine::new();
    pair(&machine, "low", &[], &machine, "peer");
    let low = machine.index("low");
    let others: Vec<_> = (1..=FAR)
        .map(|id| {
            let other = Machine::new();
            vlan(&machine, low, id, &other, "vlan");
            other
        })
        .collect();
    let has_vlan = |other: &Machine| other.names().iter().any(|name| name == "vlan");
    expect(others.iter().all(has_vlan), true, "a VLAN in each");
    expect(machine.remove("peer"), 0, "a pile that goes");
    expect(others.iter().any(has_vlan), false, "a VLAN that stays");
}

fn check(name: &str, bound: bool, go: impl Fn() -> usize) {
    let enough = (0..if bound { TRIES } else { 1 }).any(|_| {
        let parts = go();
        println!("{name}: went in {parts} parts or more");
        parts >= PARTS
    });
    expect(enough || !bound, true, name);
}

fn main() {
    let cpus = cpu::usable();
    let (own, other) = (cpus[0], cpus[cpus.len() - 1]);
    let bound = is_epitaph() && own != other;
    // On a busy host all of these go between a few looks of the program. A kernel
    // that keeps the lock for them does so for those of `above` too.
    check("beside", false, || ended(beside));
    check("above", bound, || ended(above));
    // The program and the thread that deletes have a CPU each.
    cpu::pin(own);
    check("ports", bound, || ports(other));
    // An optimized kernel has all of these gone after a few steps of the
    // program, too few to judge by. The ports go the same way.
    check("deleted", false, || below(other));
    scattered();
}
