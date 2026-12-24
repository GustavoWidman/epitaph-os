//! The memory that the queues of TCP sockets keep, as `sockstat` has it for the
//! whole machine: all that nobody reads counts, however it gets to the other
//! end, and is off the count again whichever way it goes.

use std::io::Read;
use std::net::{TcpListener, TcpStream};

use cases::identity::{expect, must};
use cases::networks::*;
use cases::tcp_memory::*;
use cases::turns::reset;

/// How many connections there are at a time.
const COUNT: usize = 8;

/// The ends that write and those that were accepted.
type Ends = (Vec<TcpStream>, Vec<TcpStream>);
/// A way for them to go, and what it leaves open.
type Way = fn(Ends) -> Option<Ends>;

fn main() {
    let marks = marks();
    let [low, pressure, high] = marks;
    assert!(0 < low && low < pressure && pressure < high, "{marks:?}");
    must(std::fs::write(MARKS, "1000 2000"), "two marks");
    expect(read(MARKS), format!("1000\t2000\t{high}\n"), MARKS);
    let all = format!("{low} {pressure} {high}");
    must(std::fs::write(MARKS, all), "all marks");

    let machine = Machine::new();
    let elsewhere = machine.on(|| std::fs::write(MARKS, "1 2 3"));
    assert!(elsewhere.is_err(), "the marks of another namespace");
    machine.raise("lo");
    let late = late(COUNT);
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
            let (writers, written) = full(&machine, &listener, COUNT, segments);
            let readers = (0..COUNT).map(|_| must(listener.accept(), "accept").0);
            let ends = (writers, readers.collect());
            holds(written, &what);
            let open = end(ends);
            is_back(&what);
            drop(open);
        }
        let listener = listen();
        let (writers, written) = full(&machine, &listener, COUNT, segments);
        holds(written, "not accepted");
        drop(listener);
        is_back("not accepted");
        drop(writers);
    }

    let listener = listen();
    let (writers, written) = full(&machine, &listener, COUNT, false);
    holds(written, "in a namespace");
    drop((writers, listener, machine));
    is_back("with the namespace");
}
