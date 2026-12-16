//! A connection on one machine goes on undisturbed as something begins to
//! look at its segments and stops again: a rule, a packet socket or a filter
//! of its own. Rules and filters that drop segments hold the stream up until
//! they go, and so does a machine that loses the address.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::expect;
use cases::net::*;
use cases::netlink::{IFA_LOCAL, RTM_DELADDR};
use cases::networks::Machine;
use cases::nftables::{self, count, packets, to_port, verdict, Batch, DROP, INPUT, OUTPUT};
use cases::packet::{attach, bound, insn, receive, ETH_HEADER, ETH_P_ALL, RET_K, WAIT_MS};

const TCP: u8 = 6;
const SO_DETACH_FILTER: i32 = 27;
const QUIET: Duration = Duration::from_millis(100);

fn main() {
    rules();
    taps();
    filters();
    addresses();
    storm();
}

/// A connection of `machine` with itself, and the port it goes to.
fn connection(machine: &Machine, address: &str) -> (TcpStream, TcpStream, u16) {
    let listener = must(machine.on(|| TcpListener::bind((address, 0))), "a listener");
    let to = must(listener.local_addr(), "its address");
    let near = must(machine.on(|| TcpStream::connect(to)), "a connection");
    let (far, _) = must(listener.accept(), "the connection");
    for end in [&near, &far] {
        must(end.set_nodelay(true), "TCP_NODELAY");
    }
    (near, far, to.port())
}

fn gets(stream: &mut TcpStream, want: &[u8], what: &str) {
    must(
        stream.set_read_timeout(Some(Duration::from_secs(8))),
        "a timeout",
    );
    let mut got = vec![0; want.len()];
    must(stream.read_exact(&mut got), what);
    expect(&got[..], want, what);
}

fn gets_nothing(stream: &mut TcpStream, what: &str) {
    must(stream.set_read_timeout(Some(QUIET)), "a timeout");
    let got = stream.read(&mut [0; 64]).map_err(|error| error.kind());
    expect(got, Err(ErrorKind::WouldBlock), what);
}

fn puts(stream: &mut TcpStream, data: &[u8]) {
    must(stream.write_all(data), "a write");
}

/// Says something each way.
fn chats(near: &mut TcpStream, far: &mut TcpStream, what: &str) {
    puts(near, b"question");
    gets(far, b"question", what);
    puts(far, b"answer");
    gets(near, b"answer", what);
}

fn rules() {
    for (name, hook) in [("input", INPUT), ("output", OUTPUT)] {
        let machine = Machine::new();
        let (mut near, mut far, port) = connection(&machine, "127.0.0.1");
        chats(&mut near, &mut far, "a chat without rules");
        Batch::new()
            .table()
            .counter("seen")
            .base(name, ("filter", hook, 0), nftables::ACCEPT)
            .rule(name, &[to_port(TCP, port), count("seen")])
            .load(&machine);
        expect(packets(&machine, "seen"), 0, "the packets at first");
        chats(&mut near, &mut far, "a chat with a rule");
        let seen = packets(&machine, "seen");
        expect(seen > 0, true, "packets that a rule counted");

        Batch::new()
            .rule(name, &[to_port(TCP, port), verdict(DROP, "")])
            .load(&machine);
        puts(&mut near, b"held ");
        puts(&mut near, b"up");
        gets_nothing(&mut far, "what a rule drops");
        puts(&mut far, b"not held up");
        gets(&mut near, b"not held up", "what no rule drops");
        Batch::new().flush(name).load(&machine);
        gets(&mut far, b"held up", "what a rule had dropped");
        chats(&mut near, &mut far, "a chat without the rules");
        Batch::new().forget().load(&machine);
        chats(&mut near, &mut far, "a chat without the chain");
    }
}

/// The payload and the sequence number of a segment to `port`, if `frame` is
/// one with a payload.
fn segment(frame: &[u8], port: u16) -> Option<(u32, Vec<u8>)> {
    let packet = frame.get(ETH_HEADER..)?;
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    let tcp = packet.get(20..total)?;
    let to = u16::from_be_bytes([tcp[2], tcp[3]]);
    let header = usize::from(tcp[12] >> 4) * 4;
    let payload = tcp.get(header..)?.to_vec();
    let sequence = u32::from_be_bytes(tcp[4..8].try_into().ok()?);
    (packet[9] == TCP && to == port && !payload.is_empty()).then_some((sequence, payload))
}

/// A packet socket gets every segment from its first day to its last, and
/// their numbers count what went before.
fn taps() {
    let machine = Machine::new();
    let lo = machine.index("lo");
    let (mut near, mut far, port) = connection(&machine, "127.0.0.1");
    let tap = || machine.on(|| bound(SOCK_RAW, ETH_P_ALL, lo));
    let sees = |tap: &OwnedFd, payload: &[u8]| {
        let wanted = |frame: &[u8]| segment(frame, port).is_some();
        let (frame, _) =
            receive(tap, WAIT_MS, wanted).unwrap_or_else(|| cases::fail("the tap got no segment"));
        let (sequence, got) = segment(&frame, port).expect("a segment");
        expect(&got[..], payload, "the payload of a segment");
        sequence
    };
    puts(&mut near, b"before");
    let first = tap();
    puts(&mut near, b"first");
    let begin = sees(&first, b"first");
    drop(first);
    let unseen = pattern(1, 200_000);
    let sent = unseen.clone();
    let mut writer = must(near.try_clone(), "dup");
    let writer = thread::spawn(move || puts(&mut writer, &sent));
    gets(&mut far, b"beforefirst", "the stream with a tap");
    gets(&mut far, &unseen, "the stream without one");
    expect(writer.join().is_ok(), true, "the writer");
    let second = tap();
    puts(&mut near, b"second");
    let end = sees(&second, b"second");
    expect(end.wrapping_sub(begin), 5 + 200_000, "what went between");
    gets(&mut far, b"second", "the stream with a tap again");
    chats(&mut near, &mut far, "a chat with a tap");
}

/// A filter of the receiver drops segments, which come again without it.
fn filters() {
    let machine = Machine::new();
    let (mut near, mut far, _) = connection(&machine, "127.0.0.1");
    let none = [insn(RET_K, 0, 0, 0)];
    let detach = |end: &TcpStream| {
        must(set_int(end, SOL_SOCKET, SO_DETACH_FILTER, 0), "no filter");
    };
    puts(&mut near, b"unfiltered");
    must(attach(&far, &none), "a filter");
    puts(&mut near, b" filtered");
    thread::sleep(QUIET);
    detach(&far);
    gets(&mut far, b"unfiltered", "what came before the filter");
    gets(&mut far, b" filtered", "what the filter had dropped");
    must(attach(&far, &none), "a filter");
    puts(&mut near, b"again");
    gets_nothing(&mut far, "what a filter drops");
    detach(&far);
    gets(&mut far, b"again", "what the filter had dropped");
    chats(&mut near, &mut far, "a chat without the filter");
}

/// The address of both ends goes and comes back, and so does the interface.
fn addresses() {
    let machine = Machine::new();
    machine.address("lo", "10.8.0.1/32");
    let (mut near, mut far, _) = connection(&machine, "10.8.0.1");
    chats(&mut near, &mut far, "a chat");
    let mut gone = [AF_INET as u8, 32, 0, 0, 0, 0, 0, 0];
    gone[4..].copy_from_slice(&machine.index("lo").to_ne_bytes());
    let local: (u16, &[u8]) = (IFA_LOCAL, &[10, 8, 0, 1]);
    let error = machine.ask(RTM_DELADDR, 0, &gone, &[local]);
    expect(error, 0, "the end of an address");
    let _ = near.write(b"held up");
    gets_nothing(&mut far, "what goes to an address that is gone");
    machine.address("lo", "10.8.0.1/32");
    gets(&mut far, b"held up", "what waited for the address");
    chats(&mut near, &mut far, "a chat with the address back");

    machine.lower("lo");
    let _ = near.write(b"and again");
    gets_nothing(&mut far, "what goes to an interface that is down");
    machine.raise("lo");
    gets(&mut far, b"and again", "what waited for the interface");
    chats(&mut near, &mut far, "a chat with the interface up");
}

/// Streams both ways, while watchers of every kind come and go.
fn storm() {
    let length = Duration::from_millis(if cases::emulated() { 3000 } else { 1500 });
    let machine = Machine::new();
    let lo = machine.index("lo");
    let until = Instant::now() + length;
    let is_over = Arc::new(AtomicBool::new(false));
    let total = Arc::new(AtomicU64::new(0));
    let mut threads = Vec::new();
    let mut filtered = Vec::new();
    for _ in 0..2 {
        let (near, far, _) = connection(&machine, "127.0.0.1");
        filtered.push(must(far.try_clone(), "dup"));
        for (from, to) in [(&near, &far), (&far, &near)] {
            let (mut from, mut to) = (must(from.try_clone(), "dup"), must(to.try_clone(), "dup"));
            let is_over = is_over.clone();
            let sent = Arc::new(AtomicU64::new(u64::MAX));
            let (end, total) = (sent.clone(), total.clone());
            threads.push(thread::spawn(move || {
                let mut at = 0u64;
                while !is_over.load(Ordering::Relaxed) {
                    let size = [1, 90_000, 17, 5000, 70_000][at as usize % 5];
                    let data: Vec<u8> = (at..at + size).map(byte).collect();
                    puts(&mut from, &data);
                    at += size;
                }
                end.store(at, Ordering::Release);
                puts(&mut from, &[0xff]);
            }));
            threads.push(thread::spawn(move || {
                must(
                    to.set_read_timeout(Some(Duration::from_secs(8))),
                    "a timeout",
                );
                let mut at = 0u64;
                let mut buffer = vec![0; 40_000];
                loop {
                    let count = must(to.read(&mut buffer), "a read") as u64;
                    let end = sent.load(Ordering::Acquire);
                    for (got, at) in buffer.iter().zip(at..at + count) {
                        let want = if at == end { 0xff } else { byte(at) };
                        if *got != want && sent.load(Ordering::Acquire) != at {
                            cases::fail(format!("byte {at} is {got}, not {want}"));
                        }
                    }
                    at += count;
                    if at > sent.load(Ordering::Acquire) {
                        total.fetch_add(at, Ordering::Relaxed);
                        return;
                    }
                }
            }));
        }
    }
    let keep = [insn(RET_K, 0, 0, u32::MAX)];
    let mut rounds = 0;
    while Instant::now() < until {
        let tap = machine.on(|| bound(SOCK_RAW, ETH_P_ALL, lo));
        Batch::new()
            .table()
            .counter("seen")
            .base("input", ("filter", INPUT, 0), nftables::ACCEPT)
            .rule("input", &[count("seen")])
            .load(&machine);
        drop(tap);
        for end in &filtered {
            must(attach(end, &keep), "a filter");
        }
        Batch::new().forget().load(&machine);
        machine.address("lo", "10.9.0.1/32");
        for end in &filtered {
            must(set_int(end, SOL_SOCKET, SO_DETACH_FILTER, 0), "no filter");
        }
        let mut gone = [AF_INET as u8, 32, 0, 0, 0, 0, 0, 0];
        gone[4..].copy_from_slice(&lo.to_ne_bytes());
        let local: (u16, &[u8]) = (IFA_LOCAL, &[10, 9, 0, 1]);
        expect(
            machine.ask(RTM_DELADDR, 0, &gone, &[local]),
            0,
            "an address",
        );
        thread::sleep(Duration::from_millis(1));
        rounds += 1;
    }
    is_over.store(true, Ordering::Relaxed);
    for thread in threads {
        expect(thread.join().is_ok(), true, "a thread");
    }
    println!(
        "{rounds} rounds, {} MiB",
        total.load(Ordering::Relaxed) >> 20
    );
}

/// The byte at `at` of every stream of the storm.
fn byte(at: u64) -> u8 {
    (at % 251) as u8
}
