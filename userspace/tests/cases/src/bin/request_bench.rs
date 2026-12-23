//! How long a request of 1 KiB takes that has a TCP connection of its own,
//! both ends of it on one CPU: on one CPU, and on up to four at once, whose
//! sockets all belong to one control group. The numbers are not judged.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};

use cases::bench::{by_threads, report};
use cases::cpu;
use cases::groups::Group;
use cases::identity::must;

const REQUEST: [u8; 100] = [0x5a; 100];
const ANSWER: [u8; 1024] = [0xa5; 1024];
/// How many connections go to an address before the next one is taken: the
/// server's ends stay for a minute.
const EACH: u32 = 10_000;
const SAMPLES: usize = 9;

/// What the CPU `at` does over and over: a client connects and asks, a server
/// answers and closes, and the client reads to the end.
fn requests(at: usize) -> impl FnMut() {
    cpu::pin(at);
    let listener = must(TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)), "bind");
    let port = must(listener.local_addr(), "the port").port();
    let mut made = 0;
    move || {
        let turn = (made / EACH) as u8;
        made += 1;
        let host = Ipv4Addr::new(127, 1 + at as u8, turn, 1);
        let mut client = must(TcpStream::connect((host, port)), "connect");
        must(client.write_all(&REQUEST), "ask");
        let (mut server, _) = must(listener.accept(), "accept");
        let mut buf = [0; 2048];
        assert_eq!(must(server.read(&mut buf), "read"), REQUEST.len());
        must(server.write_all(&ANSWER), "answer");
        drop(server);
        let mut got = 0;
        while let count @ 1.. = must(client.read(&mut buf), "read") {
            got += count;
        }
        assert_eq!(got, ANSWER.len());
    }
}

fn main() {
    let cpus = cpu::usable();
    let (root, group) = (Group::root(), Group::new("requests", ""));
    group.set("cgroup.procs", 0);
    let mut report = report();
    for (name, count) in [("alone", 1), ("together", cpus.len().min(4))] {
        let sample = |_| by_threads(count, |of| requests(cpus[of]));
        let mut samples: Vec<f64> = (0..SAMPLES).map(sample).collect();
        samples.sort_by(f64::total_cmp);
        report(&format!("request_{name}"), samples[SAMPLES / 2], "ns");
    }
    root.set("cgroup.procs", 0);
    group.remove();
}
