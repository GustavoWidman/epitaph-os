//! Links that form a loop, one of them with a queueing discipline, keep a
//! broadcast going round for ever. Whoever sent it goes on all the same, and
//! so do others on the CPU.

use std::net::UdpSocket;
use std::thread;
use std::time::Duration;

use cases::cpu::pin;
use cases::identity::expect;
use cases::namespaces::must;
use cases::networks::*;

fn main() {
    pin(0);
    for kind in ["pfifo", "fq_codel"] {
        let machine = Machine::new();
        expect(machine.add("bridge", "br", &[], &[]), 0, "a bridge");
        machine.join("a", &machine, "b");
        machine.queue("a", kind);
        machine.address("br", "10.2.0.1/24");
        let sender = machine.on(|| must(UdpSocket::bind("10.2.0.1:0"), "bind"));
        must(sender.set_broadcast(true), "SO_BROADCAST");
        for port in ["a", "b"] {
            expect(machine.enslave(port, "br"), 0, "a port");
        }
        machine.raise("br");
        eventually("the bridge", || machine.runs("br"));
        for _ in 0..10 {
            must(sender.send_to(b"round", "10.2.0.255:9"), "send");
            thread::sleep(Duration::from_millis(1));
        }
        machine.lower("a");
        must(sender.send_to(b"last", "10.2.0.255:9"), "send");
    }
}
