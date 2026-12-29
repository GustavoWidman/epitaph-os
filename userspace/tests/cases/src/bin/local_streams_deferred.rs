//! `TCP_DEFER_ACCEPT` on a listener whose clients are on the same machine.
//! `accept` gets a connection with its first data, with its end or when the
//! time is over, never before, and keeps a stream whole whichever way its bytes
//! go. Once a connection is accepted, nothing sends its bytes through `lo`.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::thread;
use std::time::{Duration, Instant};

use cases::ev::{self, epoll_add, epoll_create1, epoll_events, read_bytes, EPOLLET, EPOLLIN};
use cases::identity::{expect, must};
use cases::net::{
    bind, get_opt, listen, local_addr, pattern, poll_one, set_int, set_opt, socket, TcpInfo,
    AF_INET, AF_INET6, IPPROTO_TCP, POLLIN, SOCK_RAW, SOCK_STREAM, SOL_SOCKET, SO_LINGER,
    SO_REUSEPORT, TCP_DEFER_ACCEPT, TCP_INFO,
};
use cases::networks::{eventually, tcp_count, Machine};
use cases::nftables::{self, protocol, verdict, Batch, DROP, INPUT};
use cases::packet::{bound, ETH_P_ALL};
use cases::turns::is_epitaph;

const TIOCOUTQ: u64 = 0x5411;
const ESTABLISHED: u8 = 1;
/// Seconds that no test waits for the end of.
const LONG: i32 = 60;
const ROUNDS: u64 = 1000;

extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

fn main() {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        goes_straight(address);
        waits_for_data(address);
        before_accept(address);
        the_time_is_over(address);
        ends_before_accept(address);
        a_full_queue(address);
        the_listener_closes(address);
        another_listener_takes_over(address);
        seen_on_the_way(address);
    }
}

fn listener_of(machine: &Machine, address: SocketAddr, seconds: i32, backlog: i32) -> TcpListener {
    let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
    let listener = machine.on(|| must(socket(family, SOCK_STREAM), "socket"));
    must(
        set_int(&listener, SOL_SOCKET, SO_REUSEPORT, 1),
        "SO_REUSEPORT",
    );
    let set = set_int(&listener, IPPROTO_TCP, TCP_DEFER_ACCEPT, seconds);
    must(set, "TCP_DEFER_ACCEPT");
    must(bind(&listener, address), "bind");
    must(listen(&listener, backlog), "listen");
    listener.into()
}

fn listener(machine: &Machine, address: &str, seconds: i32) -> TcpListener {
    listener_of(machine, must(address.parse(), "an address"), seconds, 128)
}

fn connect(machine: &Machine, listener: &TcpListener) -> TcpStream {
    let to = must(local_addr(listener), "its address");
    ready(must(machine.on(|| TcpStream::connect(to)), "a connection"))
}

fn waiting(listener: &TcpListener, wait: i32) -> bool {
    must(poll_one(listener, POLLIN, wait), "poll") == POLLIN
}

fn accept(listener: &TcpListener) -> TcpStream {
    expect(waiting(listener, 8000), true, "a connection to accept");
    ready(must(listener.accept(), "the connection").0)
}

fn ready(end: TcpStream) -> TcpStream {
    must(end.set_nodelay(true), "TCP_NODELAY");
    let limit = Some(Duration::from_secs(8));
    must(end.set_read_timeout(limit), "a timeout");
    end
}

fn puts(mut stream: &TcpStream, data: &[u8]) {
    must(stream.write_all(data), "a write");
}

fn gets(mut stream: &TcpStream, want: &[u8], what: &str) {
    let mut got = vec![0; want.len()];
    must(stream.read_exact(&mut got), what);
    expect(got == want, true, what);
}

fn ends(mut stream: &TcpStream, what: &str) {
    expect(must(stream.read(&mut [0; 8]), what), 0, what);
}

fn is_reset(mut stream: &TcpStream, what: &str) {
    let error = stream.read(&mut [0; 8]).map_err(|error| error.kind());
    expect(error, Err(ErrorKind::ConnectionReset), what);
}

fn chat(near: &TcpStream, far: &TcpStream, round: u64) {
    let (question, answer) = (pattern(round, 100), pattern(round + 1, 1200));
    puts(near, &question);
    gets(far, &question, "a question");
    puts(far, &answer);
    gets(near, &answer, "an answer");
}

fn info(stream: &impl AsRawFd) -> TcpInfo {
    must(get_opt(stream, IPPROTO_TCP, TCP_INFO), "TCP_INFO")
}

/// The connections that wait for `accept`.
fn queued(listener: &TcpListener) -> u32 {
    info(listener).unacked
}

fn resets(stream: TcpStream) {
    must(
        set_opt(&stream, SOL_SOCKET, SO_LINGER, &[1, 0]),
        "SO_LINGER",
    );
}

/// How many packets the CPUs have received from devices, `lo` too.
fn received() -> u64 {
    let path = "/proc/softirqs";
    let text = must(std::fs::read_to_string(path), path);
    let line = text.lines().find(|line| line.contains("NET_RX:"));
    let numbers = line.unwrap_or_default().split_whitespace().skip(1);
    numbers
        .filter_map(|number| number.parse::<u64>().ok())
        .sum()
}

/// Questions and answers that nothing has to see.
fn chats_alone(near: &TcpStream, far: &TcpStream, what: &str) {
    let before = received();
    (0..ROUNDS).for_each(|round| chat(near, far, round));
    let segments = received() - before;
    println!("{what}: {segments} segments in {ROUNDS} rounds");
    // Linux has no other way.
    if is_epitaph() {
        expect(segments < ROUNDS / 5, true, what);
    }
    is_settled([near, far], what);
}

/// All that was sent has arrived, as both ends see it.
fn is_settled(ends: [&TcpStream; 2], what: &str) {
    for end in ends {
        eventually(what, || {
            let mut left = -1;
            // SAFETY: the kernel writes one number to `left`.
            let result = unsafe { ioctl(end.as_raw_fd(), TIOCOUTQ, &mut left) };
            expect(result, 0, "SIOCOUTQ");
            let info = info(end);
            (left, info.unacked, info.lost) == (0, 0, 0)
        });
    }
}

fn goes_straight(address: &str) {
    let machine = Machine::new();
    let listener = listener(&machine, address, LONG);
    let near = connect(&machine, &listener);
    puts(&near, b"first");
    let far = accept(&listener);
    gets(&far, b"first", "the first data");
    chats_alone(&near, &far, "a deferred connection");
}

/// `poll` and `epoll` of a listener tell of a connection as it has data, once
/// for each, and the client is connected all along.
fn waits_for_data(address: &str) {
    let machine = Machine::new();
    let listener = listener(&machine, address, LONG);
    // SAFETY: a call without pointers.
    let epoll = ev::must(unsafe { epoll_create1(0) } as isize, "epoll_create1") as i32;
    epoll_add(epoll, listener.as_raw_fd(), EPOLLIN | EPOLLET, 7);
    let events = |wait| epoll_events(epoll, wait);
    let clients: Vec<_> = (0..4).map(|_| connect(&machine, &listener)).collect();
    expect(events(100), vec![], "events before any data");
    expect(waiting(&listener, 0), false, "a listener before any data");
    must(listener.set_nonblocking(true), "O_NONBLOCK");
    let early = listener.accept().map(drop).map_err(|error| error.kind());
    expect(early, Err(ErrorKind::WouldBlock), "accept before any data");
    must(listener.set_nonblocking(false), "O_NONBLOCK");
    // Not in the order in which they came.
    for (index, near) in clients.iter().enumerate().rev() {
        expect(info(near).state, ESTABLISHED, "the state of a client");
        expect(queued(&listener), 0, "the connections in the queue");
        puts(near, &[index as u8]);
        expect(
            events(8000),
            vec![(EPOLLIN, 7)],
            "the event of the first data",
        );
        expect(queued(&listener), 1, "the connections in the queue");
        let far = accept(&listener);
        gets(&far, &[index as u8], "the first data");
        chat(near, &far, index as u64);
        expect(events(20), vec![], "events after the first data");
    }
    // One that waits in `accept` meanwhile.
    let near = connect(&machine, &listener);
    let waiter = must(listener.try_clone(), "dup");
    let waiter = thread::spawn(move || must(waiter.accept(), "accept").0);
    thread::sleep(Duration::from_millis(100));
    expect(waiter.is_finished(), false, "accept before any data");
    puts(&near, b"late");
    let far = ready(waiter.join().unwrap());
    gets(&far, b"late", "the first data");
}

/// A client that says a lot, before and after the connection is accepted.
fn before_accept(address: &str) {
    let machine = Machine::new();
    let listener = listener(&machine, address, LONG);
    for round in 0..40 {
        // Byte by byte at first, with a call for each.
        let length = if round == 0 { 30_000 } else { 300_000 };
        let data = pattern(round, length);
        let near = connect(&machine, &listener);
        let writer = must(near.try_clone(), "dup");
        let sent = data.clone();
        let writer = thread::spawn(move || {
            for piece in sent.chunks(1 + 700 * round as usize) {
                puts(&writer, piece);
            }
        });
        let far = accept(&listener);
        gets(&far, &data, "what came before and after accept");
        expect(writer.join().is_ok(), true, "the writer");
        chat(&near, &far, round);
    }
}

/// Clients that say nothing are accepted all the same at the end of the time,
/// and what they say later arrives.
fn the_time_is_over(address: &str) {
    let machine = Machine::new();
    let listener = listener(&machine, address, 1);
    let begin = Instant::now();
    let clients: Vec<_> = (0..8).map(|_| connect(&machine, &listener)).collect();
    expect(waiting(&listener, 300), false, "a listener before the end");
    let mut ends: Vec<_> = clients.iter().map(|_| accept(&listener)).collect();
    let took = begin.elapsed();
    expect(took > Duration::from_millis(800), true, "not too early");
    expect(took < Duration::from_secs(6), true, "not too late");
    for near in &clients {
        let local = must(near.local_addr(), "an address");
        let is_its_end = |far: &TcpStream| far.peer_addr().is_ok_and(|peer| peer == local);
        let place = ends.iter().position(is_its_end);
        let far = ends.swap_remove(must(place.ok_or("no end"), "the other end"));
        must(far.set_nonblocking(true), "O_NONBLOCK");
        let early = (&far).read(&mut [0; 8]).map_err(|error| error.kind());
        expect(early, Err(ErrorKind::WouldBlock), "a read before any data");
        must(far.set_nonblocking(false), "O_NONBLOCK");
        chat(near, &far, 0);
    }
    let near = connect(&machine, &listener);
    let far = accept(&listener);
    chats_alone(&near, &far, "after the end of the time");
}

fn ends_before_accept(address: &str) {
    let machine = Machine::new();
    let listener = listener(&machine, address, LONG);

    let near = connect(&machine, &listener);
    puts(&near, b"all of it");
    drop(near);
    let far = accept(&listener);
    gets(&far, b"all of it", "the data of a client that closed");
    ends(&far, "the end of a client that closed");

    let near = connect(&machine, &listener);
    puts(&near, b"a question");
    puts(&near, b", whole");
    must(near.shutdown(Shutdown::Write), "shutdown");
    let far = accept(&listener);
    gets(
        &far,
        b"a question, whole",
        "the data of a half closed client",
    );
    ends(&far, "the end of a half closed client");
    puts(&far, b"an answer");
    drop(far);
    gets(&near, b"an answer", "the answer");
    ends(&near, "the end of the answer");

    // The end alone is news enough.
    let near = connect(&machine, &listener);
    must(near.shutdown(Shutdown::Write), "shutdown");
    let far = accept(&listener);
    ends(&far, "the end of a client that said nothing");
    puts(&far, b"an answer");
    gets(&near, b"an answer", "the answer to nothing");

    let near = connect(&machine, &listener);
    puts(&near, b"lost");
    expect(waiting(&listener, 8000), true, "the first data");
    resets(near);
    let far = accept(&listener);
    let mut all = Vec::new();
    let error = (&far).read_to_end(&mut all).map_err(|error| error.kind());
    expect(
        error,
        Err(ErrorKind::ConnectionReset),
        "a client that reset",
    );

    // Nobody hears of one that said nothing and is reset.
    resets(connect(&machine, &listener));
    expect(waiting(&listener, 200), false, "a silent client that reset");
    expect(queued(&listener), 0, "the connections in the queue");
}

/// Clients that say nothing take no place in the queue. The data that comes to
/// a full queue comes again when there is room.
fn a_full_queue(address: &str) {
    let machine = Machine::new();
    let to = must(address.parse(), "an address");
    let listener = listener_of(&machine, to, LONG, 3);
    let says = |index: usize, near: &TcpStream| puts(near, &pattern(index as u64, 2000));
    let mut clients: Vec<_> = (0..2).map(|_| connect(&machine, &listener)).collect();
    expect(queued(&listener), 0, "the queue of silent clients");
    // The queue takes one more than `listen` was told.
    for index in 2..6 {
        let near = connect(&machine, &listener);
        says(index, &near);
        eventually("a place in the queue", || {
            queued(&listener) == index as u32 - 1
        });
        clients.push(near);
    }
    for (index, near) in clients.iter().enumerate().take(2) {
        let dropped = tcp_count(&machine, "ListenOverflows");
        says(index, near);
        eventually("data that was dropped", || {
            tcp_count(&machine, "ListenOverflows") > dropped
        });
        expect(info(near).state, ESTABLISHED, "the state of a client");
        expect(queued(&listener), 4, "a full queue");
    }
    let mut left: Vec<_> = clients.iter().enumerate().collect();
    while !left.is_empty() {
        let far = accept(&listener);
        let peer = must(far.peer_addr(), "an address");
        let is_its_end = |(_, near): &(usize, &TcpStream)| near.local_addr().unwrap() == peer;
        let place = left.iter().position(is_its_end);
        let (index, near) = left.swap_remove(must(place.ok_or("no client"), "the client"));
        gets(&far, &pattern(index as u64, 2000), "the first data");
        chat(near, &far, index as u64);
    }
    expect(queued(&listener), 0, "the queue at the end");
}

/// With the listener gone, a connection it never handed out is reset: at once
/// if it was in the queue, and as the client says something if it was not.
fn the_listener_closes(address: &str) {
    let machine = Machine::new();
    let listener = listener(&machine, address, LONG);
    let silent = connect(&machine, &listener);
    let heard = connect(&machine, &listener);
    puts(&heard, b"first");
    expect(waiting(&listener, 8000), true, "the first data");
    drop(listener);
    is_reset(&heard, "a connection in the queue");
    expect(info(&silent).state, ESTABLISHED, "the state of a client");
    puts(&silent, b"too late");
    is_reset(&silent, "a connection that said nothing");
}

/// With `tcp_migrate_req`, another listener of the port gets the connections.
fn another_listener_takes_over(address: &str) {
    const CLIENTS: usize = 24;
    let machine = Machine::new();
    machine.set("ipv4/tcp_migrate_req", 1);
    let first = listener(&machine, address, LONG);
    let to = must(local_addr(&first), "its address");
    let second = listener_of(&machine, to, LONG, 128);
    let clients: Vec<_> = (0..CLIENTS).map(|_| connect(&machine, &first)).collect();
    let (heard, silent) = clients.split_at(CLIENTS / 2);
    heard.iter().for_each(|near| puts(near, b"first"));
    let all = || queued(&first) + queued(&second);
    eventually("the first data", || all() as usize == heard.len());
    drop(first);
    silent.iter().for_each(|near| puts(near, b"first"));
    let mut ends: Vec<_> = clients.iter().map(|_| accept(&second)).collect();
    for near in &clients {
        let local = must(near.local_addr(), "an address");
        let is_its_end = |far: &TcpStream| far.peer_addr().is_ok_and(|peer| peer == local);
        let place = ends.iter().position(is_its_end);
        let far = ends.swap_remove(must(place.ok_or("no end"), "the other end"));
        gets(&far, b"first", "the first data");
        chat(near, &far, 0);
    }
}

/// A packet socket and a rule on `lo` that begin after the connection does.
fn seen_on_the_way(address: &str) {
    let machine = Machine::new();
    let lo = machine.index("lo");
    let listener = listener(&machine, address, LONG);

    let near = connect(&machine, &listener);
    let tap = machine.on(|| bound(SOCK_RAW, ETH_P_ALL, lo));
    puts(&near, b"the first of all");
    let far = accept(&listener);
    gets(&far, b"the first of all", "the first data");
    puts(&far, b"the answer to it");
    gets(&near, b"the answer to it", "the answer");
    let mut seen = Vec::new();
    while must(poll_one(&tap, POLLIN, 100), "poll") == POLLIN {
        let mut packet = [0; 2048];
        let length = read_bytes(tap.as_raw_fd(), &mut packet);
        seen.extend_from_slice(&packet[..must(usize::try_from(length), "a packet")]);
    }
    for text in [&b"the first of all"[..], b"the answer to it"] {
        let found = seen.windows(text.len()).any(|part| part == text);
        expect(found, true, "what a packet socket sees");
    }
    drop(tap);
    chat(&near, &far, 0);

    let near = connect(&machine, &listener);
    Batch::new()
        .table()
        .base("input", ("filter", INPUT, 0), nftables::ACCEPT)
        .rule("input", &[protocol(6), verdict(DROP, "")])
        .load(&machine);
    puts(&near, b"held up");
    expect(waiting(&listener, 300), false, "data that a rule drops");
    Batch::new().forget().load(&machine);
    let far = accept(&listener);
    gets(&far, b"held up", "the data after the rule is gone");
    chats_alone(&near, &far, "after a rule");
}
