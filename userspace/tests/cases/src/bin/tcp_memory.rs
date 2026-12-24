//! The memory that the queues of TCP sockets keep, as `sockstat` has it for the
//! whole machine: all that nobody reads counts, however it gets to the other
//! end, and is off the count again whichever way it goes.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::available_parallelism;

use cases::identity::{expect, must};
use cases::net::*;
use cases::networks::*;
use cases::turns::{is_epitaph, reset};

const PAGE: usize = 4096;
const TCP_USER_TIMEOUT: i32 = 18;
const MARKS: &str = "/proc/sys/net/ipv4/tcp_mem";
/// How many connections there are at a time.
const COUNT: usize = 8;

/// The ends that write and those that were accepted.
type Ends = (Vec<TcpStream>, Vec<TcpStream>);
/// A way for them to go, and what it leaves open.
type Way = fn(Ends) -> Option<Ends>;

fn read(path: &str) -> String {
    must(std::fs::read_to_string(path), path)
}

/// The pages that all TCP sockets keep.
fn pages() -> usize {
    let text = read("/proc/thread-self/net/sockstat");
    let tcp = text.lines().find(|line| line.starts_with("TCP:"));
    let (_, pages) = tcp.and_then(|line| line.split_once(" mem ")).expect("mem");
    must(pages.trim().parse(), "a number")
}

/// Connections of `machine` in which more was written than there is room for,
/// and how many pages that is. Nobody reads or looks at the other ends. Segments
/// carry it if `segments`, where the ends may otherwise do without.
fn full(machine: &Machine, listener: &TcpListener, segments: bool) -> (Vec<TcpStream>, usize) {
    let address: SocketAddr = must(listener.local_addr(), "an address");
    let mut written = 0;
    let writers = (0..COUNT).map(|_| {
        let mut writer = machine.on(|| must(TcpStream::connect(address), "connect"));
        if segments {
            let time = set_int(&writer, IPPROTO_TCP, TCP_USER_TIMEOUT, 60_000);
            must(time, "TCP_USER_TIMEOUT");
        }
        must(writer.set_nonblocking(true), "nonblocking");
        loop {
            match writer.write(&[7; 32 << 10]) {
                Ok(count) => written += count,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => cases::fail(format!("write: {error}")),
            }
        }
        writer
    });
    let writers = writers.collect();
    (writers, written / PAGE)
}

fn main() {
    let marks = read(MARKS);
    let marks: Vec<usize> = marks
        .split_whitespace()
        .map(|mark| must(mark.parse(), "a number"))
        .collect();
    let [low, pressure, high] = marks[..] else {
        cases::fail(format!("three marks: {marks:?}"))
    };
    assert!(0 < low && low < pressure && pressure < high, "{marks:?}");
    must(std::fs::write(MARKS, "1000 2000"), "two marks");
    expect(read(MARKS), format!("1000\t2000\t{high}\n"), MARKS);
    let all = format!("{low} {pressure} {high}");
    must(std::fs::write(MARKS, all), "all marks");

    let machine = Machine::new();
    let elsewhere = machine.on(|| std::fs::write(MARKS, "1 2 3"));
    assert!(elsewhere.is_err(), "the marks of another namespace");
    machine.raise("lo");
    // The first page that a connection hands over directly does not count, and
    // each CPU of Linux has up to a megabyte that it counts later.
    let late = match is_epitaph() {
        true => 2 * COUNT,
        false => must(available_parallelism(), "CPUs").get() * (1 << 20) / PAGE,
    };
    let before = pages();

    let ways: [(&str, Way); 4] = [
        ("read", |(writers, mut readers)| {
            for writer in &writers {
                must(writer.shutdown(std::net::Shutdown::Write), "shutdown");
            }
            for reader in &mut readers {
                must(reader.read_to_end(&mut Vec::new()), "read");
            }
            Some((writers, readers))
        }),
        ("reset", |(writers, readers)| {
            writers.into_iter().for_each(reset);
            drop(readers);
            None
        }),
        ("closed by who writes", |(writers, readers)| {
            drop(writers);
            drop(readers);
            None
        }),
        ("closed by who reads", |(writers, readers)| {
            drop(readers);
            drop(writers);
            None
        }),
    ];
    let listen = || machine.on(|| must(TcpListener::bind("127.0.0.1:0"), "listen"));
    let holds = |written: usize, what: &str| {
        let now = pages();
        assert!(
            now + late >= before + written,
            "{what}: {before} pages, {written} written, now {now}"
        );
    };
    let is_back = |what: &str| {
        let done = || pages() <= before + late;
        eventually_or(what, done, || format!("{before} pages, now {}", pages()));
    };
    for segments in [false, true] {
        for (way, end) in ways {
            let what = format!("{way}, segments {segments}");
            let listener = listen();
            let (writers, written) = full(&machine, &listener, segments);
            let readers = (0..COUNT).map(|_| must(listener.accept(), "accept").0);
            let ends = (writers, readers.collect());
            holds(written, &what);
            let open = end(ends);
            is_back(&what);
            drop(open);
        }
        let listener = listen();
        let (writers, written) = full(&machine, &listener, segments);
        holds(written, "not accepted");
        drop(listener);
        is_back("not accepted");
        drop(writers);
    }

    let listener = listen();
    let (writers, written) = full(&machine, &listener, false);
    holds(written, "in a namespace");
    drop((writers, listener, machine));
    is_back("with the namespace");
}
