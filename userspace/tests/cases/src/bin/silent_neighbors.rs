//! Packets wait for the neighbors they are for. Those for hosts that are not
//! there, however many, keep nobody from a neighbor that answers.

use std::iter;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use cases::identity::expect;
use cases::namespaces::must;
use cases::networks::Machine;

/// How many hosts are asked for in vain, and what waits for each: datagrams
/// of many fragments, and empty ones for the room that those leave.
const HOSTS: u16 = 128;
const LARGE: usize = 2;
const SMALL: usize = 60;

fn main() {
    let [here, there] = [Machine::new(), Machine::new()];
    here.join("up", &there, "up");
    here.address("up", "10.5.0.1/16");
    there.address("up", "10.5.0.2/16");
    let data = [0; 60_000];
    for host in 0..HOSTS {
        let [high, low] = host.to_be_bytes();
        let to = Ipv4Addr::new(10, 5, 1 + high, low);
        // What waits counts for the socket that sent it.
        let socket = here.on(|| must(UdpSocket::bind("0.0.0.0:0"), "a socket"));
        must(socket.set_nonblocking(true), "a socket that never waits");
        for data in iter::repeat_n(&data[..], LARGE).chain(iter::repeat_n(&[][..], SMALL)) {
            if socket.send_to(data, (to, 7000)).is_err() {
                break;
            }
        }
    }
    let wait = Duration::from_secs(1);
    let answers = here.reaches(&there, "10.5.0.2", wait);
    expect(answers, true, "whether a neighbor that answers is reached");
}
