//! Bridges that stand on many VLANs of the bridge below: many ways lead down
//! through such a pile, and a change to it is quick all the same. How high it
//! may be, and that nothing stands on itself, is checked however it is built.

use std::time::{Duration, Instant};

use cases::identity::expect;
use cases::kernel_log::spares_its_stack;
use cases::networks::*;
use cases::turns::is_epitaph;

const EBUSY: i32 = 16;
const EMLINK: i32 = 31;
const ELOOP: i32 = 40;
const VLAN_ID: u16 = 1;
/// How long a change to the pile may take.
const PATIENCE: Duration = Duration::from_millis(100);
const TRIES: usize = 5;

/// The VLANs between two bridges. Linux goes every way there is, so that
/// 200 VLANs take it seconds.
fn width() -> u16 {
    if is_epitaph() {
        200
    } else {
        25
    }
}

fn vlan(machine: &Machine, lower: &str, name: &str, id: u16) -> i32 {
    let lower = machine.index(lower).to_ne_bytes();
    let data = [(VLAN_ID, &id.to_ne_bytes()[..])];
    machine.add("vlan", name, &data, &[(IFLA_LINK, &lower)])
}

fn bridge(machine: &Machine, name: &str) {
    expect(machine.add("bridge", name, &[], &[]), 0, "a bridge");
}

/// The quickest of a few times that a VLAN comes to `lower` and goes.
fn change(machine: &Machine, lower: &str) -> Duration {
    let once = || {
        let start = Instant::now();
        expect(vlan(machine, lower, "top", 1), 0, "a VLAN on top");
        let took = start.elapsed();
        expect(machine.remove("top"), 0, "no VLAN on top");
        took
    };
    (0..TRIES).map(|_| once()).min().unwrap()
}

fn main() {
    spares_its_stack(layers);
}

fn layers() {
    let machine = Machine::new();
    machine.join("a", &machine, "b");
    expect(vlan(&machine, "a", "a.1", 1), 0, "a VLAN");
    bridge(&machine, "b0");
    for layer in 1..4 {
        let (lower, upper) = (format!("b{}", layer - 1), format!("b{layer}"));
        bridge(&machine, &upper);
        for id in 1..=width() {
            let name = format!("v{layer}.{id}");
            expect(vlan(&machine, &lower, &name, id), 0, "a VLAN");
            expect(machine.enslave(&name, &upper), 0, "a port");
        }
    }
    let took = change(&machine, "b3");
    println!("a VLAN on top took {took:?}");
    expect(took < PATIENCE, true, "a quick change");

    expect(vlan(&machine, "b3", "top", 1), 0, "the eighth");
    expect(vlan(&machine, "top", "over", 1), -EMLINK, "a ninth");
    expect(machine.enslave("top", "b0"), -EBUSY, "a loop");
    expect(machine.enslave("b3", "b0"), -ELOOP, "a bridge in a bridge");
    // What stands on the bridge counts as well as what is below the port.
    expect(machine.enslave("a.1", "b0"), -EMLINK, "ten");
    expect(machine.remove("top"), 0, "no eighth");
    expect(machine.enslave("a.1", "b0"), -EMLINK, "nine");
    expect(machine.enslave("a", "b0"), 0, "eight");
}
