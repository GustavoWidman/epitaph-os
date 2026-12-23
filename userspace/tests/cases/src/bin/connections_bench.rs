//! What a connection costs beside many others. The others wait in
//! `TIME_WAIT`: those that the client closed have a port each, and those that
//! the server closed all have the port of the server. Then the others are open,
//! and the servers' ends all have one port. Printed are, for each number of
//! them, how long it takes to make a connection and end it, how long a byte
//! takes there and back over a link, and the memory that one of the others has.
//! With more CPUs than one, all send bytes there and back at once too: over
//! connections to a listener of their own, and to the same one. The numbers are
//! not judged: the test passes whenever it runs to the end.

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use cases::bench::{by_threads, least_micros_per, report};
use cases::cpu;
use cases::identity::must;
use cases::networks::Machine;
use cases::raw::{call, Sys};

/// How many others there are.
const OTHERS: [usize; 4] = [100, 10_000, 60_000, 500_000];
/// How many of them can be open, with two descriptors each.
const MOST_OPEN: usize = 60_000;
/// A server's address has so many connections, for which the ports suffice.
const EACH: usize = 10_000;
const PORT: u16 = 7071;
/// No more others are made after this time or with less memory left, in KiB.
const PATIENCE: Duration = Duration::from_secs(8);
const LEAST_FREE: u64 = 256 << 10;
const HERE: &str = "10.9.0.1";

/// Who closes a connection first and keeps it.
#[derive(Clone, Copy, PartialEq)]
enum Keeper {
    Client,
    Server,
    /// Nobody closes it.
    Both,
}

/// Both ends of a connection.
type Ends = (TcpStream, TcpStream);

/// Makes connections and ends them or keeps them open, at most [`EACH`] to one
/// address.
struct Maker {
    keeper: Keeper,
    listener: TcpListener,
    made: usize,
    open: Vec<Ends>,
}

impl Maker {
    fn new(keeper: Keeper) -> Maker {
        Maker {
            keeper,
            listener: Maker::listen(),
            made: 0,
            open: Vec::new(),
        }
    }

    fn listen() -> TcpListener {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let at = NEXT.fetch_add(1, Ordering::Relaxed);
        let [_, _, high, low] = (at + 1).to_be_bytes();
        let address = (Ipv4Addr::new(127, 9, high, low), PORT);
        must(TcpListener::bind(address), "a listener")
    }

    fn make(&mut self) {
        if self.made == EACH {
            self.listener = Maker::listen();
            self.made = 0;
        }
        self.made += 1;
        let address = must(self.listener.local_addr(), "its address");
        let client = must(TcpStream::connect(address), "connect");
        let (server, _) = must(self.listener.accept(), "accept");
        let (first, mut second) = match self.keeper {
            Keeper::Client => (client, server),
            Keeper::Server => (server, client),
            Keeper::Both => return self.open.push((client, server)),
        };
        drop(first);
        must(second.read(&mut [0]), "the end");
    }
}

/// The number after `name` in the file at `path`.
fn number(path: &str, name: &str) -> u64 {
    let text = must(fs::read_to_string(path), path);
    let mut words = text.split_whitespace();
    words.find(|&word| word == name);
    words.next().and_then(|word| word.parse().ok()).unwrap_or(0)
}

fn free_kib() -> u64 {
    number("/proc/meminfo", "MemFree:")
}

/// Makes `count` others on all CPUs, or as many as there is time for before
/// `until`, and returns how many. The open ones go to `open`.
fn make_others(keeper: Keeper, count: usize, until: Instant, open: &mut Vec<Ends>) -> usize {
    const AT_ONCE: usize = 50;
    let left = AtomicUsize::new(count / AT_ONCE);
    let made = AtomicUsize::new(0);
    let open = Mutex::new(open);
    let more = || {
        let one_less = |left: usize| left.checked_sub(1);
        left.try_update(Ordering::Relaxed, Ordering::Relaxed, one_less)
            .is_ok()
    };
    thread::scope(|scope| {
        for &cpu in &cpu::usable() {
            let (more, made, open) = (&more, &made, &open);
            scope.spawn(move || {
                cpu::pin(cpu);
                let mut maker = Maker::new(keeper);
                while Instant::now() < until && free_kib() > LEAST_FREE && more() {
                    (0..AT_ONCE).for_each(|_| maker.make());
                    made.fetch_add(AT_ONCE, Ordering::Relaxed);
                }
                open.lock().expect("no panic").append(&mut maker.open);
            });
        }
    });
    made.into_inner()
}

/// Both ends of connections from another machine, over a link. They are made
/// after the others, so a search that goes through those finds them last.
struct Far(Vec<Ends>);

impl Far {
    /// `count` connections to one listener.
    fn new(there: &Machine, count: usize) -> Far {
        static PORTS: AtomicU16 = AtomicU16::new(PORT);
        let port = PORTS.fetch_add(1, Ordering::Relaxed);
        let listener = must(TcpListener::bind((HERE, port)), "a listener");
        let ends = (0..count).map(|_| {
            let client = there.on(|| TcpStream::connect((HERE, port)));
            let client = must(client, "a connection from there");
            let (server, _) = must(listener.accept(), "accept");
            must(client.set_nodelay(true), "nodelay");
            must(server.set_nodelay(true), "nodelay");
            (client, server)
        });
        Far(ends.collect())
    }

    /// Sends a byte there and back over each connection in turn.
    fn turns(&self) -> impl FnMut() + '_ {
        let mut ends = self.0.iter().cycle();
        move || {
            let (client, server) = ends.next().expect("a connection");
            let (mut client, mut server) = (client, server);
            must(client.write_all(b"x"), "write");
            must(server.read_exact(&mut [0]), "read");
            must(server.write_all(b"x"), "write");
            must(client.read_exact(&mut [0]), "read");
        }
    }
}

/// How many connections each CPU has.
const OWN: usize = 4;

/// Nanoseconds for a byte there and back while each CPU does the same, over
/// connections to a listener of its own and to the same.
fn at_once(there: &Machine) -> [f64; 2] {
    let cpus = cpu::usable();
    let own: Vec<Far> = cpus.iter().map(|_| Far::new(there, OWN)).collect();
    let mut all = Far::new(there, OWN * cpus.len()).0;
    let same: Vec<Far> = cpus
        .iter()
        .map(|_| Far(all.split_off(all.len() - OWN)))
        .collect();
    [own, same].map(|far| {
        by_threads(cpus.len(), |of| {
            cpu::pin(cpus[of]);
            far[of].turns()
        })
    })
}

fn measure(keeper: Keeper, name: &str, there: &Machine) {
    let mut report = report();
    let mut open = Vec::new();
    // Beside open ones too, a measured connection ends.
    let mut maker = Maker::new(match keeper {
        Keeper::Both => Keeper::Client,
        keeper => keeper,
    });
    (0..100).for_each(|_| maker.make());
    thread::sleep(Duration::from_millis(200));
    let start = Instant::now();
    let (before, mut others) = (free_kib(), 0);
    let most = match keeper {
        Keeper::Both => MOST_OPEN,
        _ => usize::MAX,
    };
    for wanted in OTHERS.into_iter().filter(|&wanted| wanted <= most) {
        let begun = Instant::now();
        let missing = wanted - others;
        let made = make_others(keeper, missing, start + PATIENCE, &mut open);
        others += made;
        let took = begun.elapsed();
        // What was freed late is back by then.
        thread::sleep(Duration::from_millis(300));
        let taken = before.saturating_sub(free_kib()) * 1024;
        let connect = least_micros_per(100, || maker.make());
        let round_trip = 1e3 * least_micros_per(3000, Far::new(there, 16).turns());
        let mut report = |what: &str, value, unit| {
            report(&format!("{name}_{wanted}_{what}"), value, unit);
        };
        report("others", others as f64, "connections");
        report("made", made as f64 / took.as_secs_f64(), "per_second");
        report("connect", connect * 1e3, "ns");
        report("round_trip", round_trip, "ns");
        if cpu::usable().len() > 1 {
            let [own, same] = at_once(there);
            report("round_trip_own_listeners", own, "ns");
            report("round_trip_same_listener", same, "ns");
        }
        report("memory", taken as f64 / others as f64, "bytes");
        if made + 50 <= missing {
            break;
        }
    }
}

fn main() {
    const RLIMIT_NOFILE: u64 = 7;
    let limit = [2 * MOST_OPEN as u64 + 1000; 2];
    let args = [0, RLIMIT_NOFILE, limit.as_ptr() as u64, 0];
    must(call(Sys::prlimit64, args), "RLIMIT_NOFILE");
    let kept = [
        (Keeper::Client, "client"),
        (Keeper::Server, "server"),
        (Keeper::Both, "open"),
    ];
    for (keeper, name) in kept {
        let (here, there) = (Machine::new(), Machine::new());
        // Linux keeps as many as the machine's memory suggests.
        let most = "/proc/sys/net/ipv4/tcp_max_tw_buckets";
        here.on(|| fs::write(most, "1000000").ok());
        here.join("near", &there, "far");
        here.address("near", &format!("{HERE}/24"));
        there.address("far", "10.9.0.2/24");
        here.on(|| measure(keeper, name, &there));
    }
}
