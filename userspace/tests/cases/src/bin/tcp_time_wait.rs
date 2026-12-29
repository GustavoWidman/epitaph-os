//! What is left of a TCP connection that this end closed first: it answers
//! late segments for a minute, makes way for a new connection with the same
//! addresses when that is safe, and there are only so many of them.

use std::io::Read;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::thread::sleep;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::net::*;
use cases::networks::*;
use cases::tcp_peer::*;

const EADDRNOTAVAIL: i32 = 99;

/// Longer than the pause between two answers to segments out of place.
const PAUSE: Duration = Duration::from_millis(600);

/// The parts that wait for seconds go at once.
fn main() {
    at_once(&[
        ("late_fin", || late_fin(&Scene::default())),
        ("segments", || {
            let scene = Scene::default();
            resets(&scene);
            new_connections(&scene);
            half_open(&scene);
            still_open(&scene);
        }),
        ("many", || {
            limit();
            listed();
            ports();
        }),
        ("addresses_again", addresses_again),
    ]);
}

/// The peer sends its end again, as if the answer was lost.
fn late_fin(scene: &Scene) {
    let listener = scene.listen();
    let peer = scene.closed(&listener, 1);
    sleep(Duration::from_millis(2500));
    assert!(peer.left(TIME_WAIT) < 58_000, "time passes");
    peer.say(FIN | ACK, peer.seq - 1, peer.stamp, &[]);
    peer.acknowledged("the end again");
    assert!(peer.left(TIME_WAIT) > 58_000, "the wait starts again");
    // However often it comes, and data too.
    for _ in 0..2 {
        peer.say(FIN | ACK, peer.seq - 1, peer.stamp, &[]);
        peer.acknowledged("the end once more");
        peer.say(ACK, peer.seq - 1, peer.stamp, b"late");
        peer.acknowledged("late data");
    }
    // If each of two ends answered the other's acknowledgments, that would go
    // on for ever.
    peer.say(ACK, peer.seq - 1, peer.stamp, &[]);
    peer.acknowledged("an old acknowledgment");
    peer.say(ACK, peer.seq - 1, peer.stamp, &[]);
    peer.silent("another right after");
}

fn resets(scene: &Scene) {
    let machine = &scene.machine;
    let listener = scene.listen();
    expect(&machine.get("ipv4/tcp_rfc1337")[..], "0", "tcp_rfc1337");
    machine.set("ipv4/tcp_rfc1337", 1);
    let peer = scene.closed(&listener, 2);
    peer.say(RST, peer.seq, peer.stamp, &[]);
    peer.silent("a reset");
    peer.left(TIME_WAIT);
    machine.set("ipv4/tcp_rfc1337", 0);
    for seq in [peer.seq - 1, peer.seq + 1] {
        peer.say(RST, seq, peer.stamp, &[]);
    }
    peer.say(RST, peer.seq, peer.stamp - 1, &[]);
    peer.silent("resets that do not fit");
    peer.left(TIME_WAIT);
    peer.say(RST, peer.seq, peer.stamp, &[]);
    peer.silent("a reset that fits");
    peer.is_gone("the connection after a reset");
}

/// SYNs with the addresses of a closed connection.
fn new_connections(scene: &Scene) {
    let listener = scene.listen();
    let peer = scene.closed(&listener, 3);
    for (seq, stamp) in [
        (peer.seq - 1, peer.stamp),
        (peer.seq + 5000, peer.stamp - 1),
    ] {
        sleep(PAUSE);
        peer.say(SYN, seq, stamp, &[]);
        peer.acknowledged("an old SYN");
        peer.left(TIME_WAIT);
    }
    // Past all that the old connection sent.
    let begins = peer.ack.wrapping_add(65537);
    let begun = |what: &str| {
        let answer = peer.expect(SYN | ACK, what);
        expect(answer.seq, begins, what);
    };
    peer.say(SYN, peer.seq + 5000, peer.stamp, &[]);
    begun("a SYN with a higher number");

    let peer = scene.closed(&listener, 4);
    let begins = peer.ack.wrapping_add(65537);
    peer.say(SYN, peer.seq - 500, peer.stamp + 1, &[]);
    let answer = peer.expect(SYN | ACK, "a SYN with a newer timestamp");
    expect(answer.seq, begins, "where the connection begins");
    expect(answer.ack, peer.seq - 499, "what it takes");

    let peer = scene.closed(&listener, 5);
    drop(listener);
    peer.say(SYN, peer.seq + 5000, peer.stamp + 1, &[]);
    peer.acknowledged("a SYN that no listener takes");
    peer.left(TIME_WAIT);
}

/// This end closed, and the peer did not yet.
fn half_open(scene: &Scene) {
    let listener = scene.listen();
    let mut peer = scene.half_closed(&listener, 6);
    assert!(peer.left(FIN_WAIT_2) > 55_000, "as long as TIME_WAIT");
    peer.say(ACK, peer.seq, peer.stamp, &[]);
    peer.silent("nothing new");
    peer.say(FIN | ACK, peer.seq, peer.stamp, &[]);
    peer.seq += 1;
    peer.acknowledged("the peer's end");
    assert!(peer.left(TIME_WAIT) > 58_000, "a minute from then");

    // Nobody is left to read it.
    let peer = scene.half_closed(&listener, 7);
    peer.say(ACK, peer.seq, peer.stamp, b"more");
    let answer = peer.expect(RST, "data");
    expect(answer.seq, peer.ack, "where the reset is");
    peer.is_gone("the connection after data");

    // Nor is it known where the peer's last connection ended, so another gets
    // no answer from the listener.
    let peer = scene.half_closed(&listener, 9);
    peer.say(SYN, peer.seq, peer.stamp + 1, &[]);
    let answer = peer.expect(RST | ACK, "a SYN before the peer's end");
    expect(answer.ack, peer.seq + 1, "what the reset takes");
    peer.is_gone("the connection after a SYN");
}

/// The program still has the connection open.
fn still_open(scene: &Scene) {
    let listener = scene.listen();
    let (mut peer, mut stream) = scene.connect(&listener, 8);
    must(stream.shutdown(Shutdown::Write), "shutdown");
    peer.expect(FIN | ACK, "the end");
    peer.ack = peer.ack.wrapping_add(1);
    peer.say(ACK | FIN, peer.seq, peer.stamp, b"last");
    peer.seq += 5;
    peer.acknowledged("the peer's end");
    peer.left(TIME_WAIT);
    let mut all = Vec::new();
    must(stream.read_to_end(&mut all), "what is there");
    expect(&all[..], b"last", "what is there");
    let code = |error: std::io::Error| error.raw_os_error();
    let named = stream.peer_addr().map_err(code);
    expect(named, Err(Some(ENOTCONN)), "the name of the peer");
    let socket = OwnedFd::from(stream);
    let to = SocketAddr::from((PEER, peer.port));
    let again = connect(&socket, to).map_err(code);
    expect(again, Err(Some(EISCONN)), "another connection");
    drop(socket);
    // It is not the program's any more.
    peer.left(TIME_WAIT);
}

/// Connections of a machine to itself that the client closed, `count` of them.
fn close_some(machine: &Machine, count: usize) {
    machine.on(|| {
        let listener = must(TcpListener::bind("127.0.0.1:0"), "a listener");
        let address = must(listener.local_addr(), "its address");
        for _ in 0..count {
            let client = must(TcpStream::connect(address), "connect");
            let (mut server, _) = must(listener.accept(), "accept");
            drop(client);
            must(server.read(&mut [0]), "the end");
        }
    });
}

fn waiting(machine: &Machine) -> usize {
    let path = "/proc/thread-self/net/sockstat";
    let text = machine.on(|| must(std::fs::read_to_string(path), path));
    let mut words = text.split_whitespace().skip_while(|word| *word != "tw");
    let count = words.nth(1).expect("a count");
    must(count.parse(), "a number")
}

fn limit() {
    let machine = Machine::new();
    let limit: usize = must(machine.get("ipv4/tcp_max_tw_buckets").parse(), "a number");
    let info = must(std::fs::read_to_string("/proc/meminfo"), "meminfo");
    let total = info.split_whitespace().nth(1).expect("MemTotal");
    let total: usize = must(total.parse(), "a number");
    // One for each 256 KiB, up to a power of two.
    let places = (total / 128).next_power_of_two().min(512 << 10);
    expect(limit, places / 2, "tcp_max_tw_buckets");

    let overflows = || tcp_count(&machine, "TCPTimeWaitOverflow");
    close_some(&machine, 5);
    eventually("closed connections", || waiting(&machine) == 5);
    expect(overflows(), 0, "connections past the limit");
    machine.set("ipv4/tcp_max_tw_buckets", 7);
    close_some(&machine, 6);
    eventually("connections past the limit", || overflows() == 4);
    expect(waiting(&machine), 7, "as many as the limit");
    expect(tcp_count(&machine, "TW"), 7, "all that waited");
    // Each namespace has its own.
    let other = Machine::new();
    expect(waiting(&other), 0, "those of another namespace");
    expect(
        other.get("ipv4/tcp_max_tw_buckets"),
        limit.to_string(),
        "its limit",
    );
}

/// A list of very many has each once.
fn listed() {
    const COUNT: usize = 400;
    let machine = Machine::new();
    close_some(&machine, COUNT);
    eventually("closed connections", || waiting(&machine) == COUNT);
    let mut ports: Vec<_> = (sockets(&machine).into_iter())
        .filter(|found| found.body[1] == TIME_WAIT)
        .map(|found| found.body[4..8].to_vec())
        .collect();
    expect(ports.len(), COUNT, "the connections in the list");
    ports.sort();
    ports.dedup();
    expect(ports.len(), COUNT, "different ones");
}

/// Who has the port of a connection that is over while its program still has it
/// open: a port that the program picked stays the socket's.
fn ports() {
    let machine = Machine::new();
    let listener = machine.on(|| must(TcpListener::bind("127.0.0.1:0"), "a listener"));
    let to = must(listener.local_addr(), "its address");
    let local = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    // The port of a client bound to `port` whose connection both ends closed.
    let over = |port: Option<u16>| {
        let client = machine.on(|| must(socket(AF_INET, SOCK_STREAM), "socket"));
        if let Some(port) = port {
            must(bind(&client, local(port)), "bind");
        }
        must(connect(&client, to), "connect");
        let (server, _) = must(listener.accept(), "accept");
        let mut client = TcpStream::from(client);
        must(client.shutdown(Shutdown::Write), "shutdown");
        drop(server);
        must(client.read(&mut [0]), "the end");
        client
    };
    let takes = |port| {
        let other = machine.on(|| must(socket(AF_INET, SOCK_STREAM), "socket"));
        bind(&other, local(port))
    };
    // None waits for late segments.
    machine.set("ipv4/tcp_max_tw_buckets", 0);
    for port in [None, Some(0)] {
        let client = over(port);
        let port = must(client.local_addr(), "an address").port();
        eventually("a port that the system picked", || takes(port).is_ok());
    }
    let client = over(Some(46000));
    sleep(SILENCE);
    must_fail(takes(46000), EADDRINUSE, "a port that the program picked");
    drop(client);
    eventually("that port once the program closed it", || {
        takes(46000).is_ok()
    });
}

/// A program connects with the addresses of a closed connection.
fn addresses_again() {
    let (one, other) = (Machine::new(), Machine::new());
    one.join("near", &other, "far");
    one.address("near", "10.6.0.1/24");
    other.address("far", "10.6.0.2/24");
    for (setting, value) in [("tcp_tw_reuse", "2"), ("tcp_tw_reuse_delay", "1000")] {
        expect(&one.get(&format!("ipv4/{setting}"))[..], value, setting);
    }
    // One port for all connections.
    one.set("ipv4/ip_local_port_range", "45000 45000");
    let own = one.on(|| must(TcpListener::bind("127.0.0.1:7001"), "a listener"));
    let far = other.on(|| must(TcpListener::bind("10.6.0.2:7001"), "a listener"));
    // Whether a program can connect, and closes first.
    let connects = |listener: &TcpListener| {
        let to = must(listener.local_addr(), "an address");
        match one.on(|| TcpStream::connect(to)) {
            Ok(client) => {
                let (mut server, _) = must(listener.accept(), "accept");
                drop(client);
                must(server.read(&mut [0]), "the end");
                true
            }
            Err(error) => {
                expect(error.raw_os_error(), Some(EADDRNOTAVAIL), "connect");
                false
            }
        }
    };
    assert!(connects(&own) && connects(&far), "free addresses");
    eventually("both closed", || waiting(&one) == 2);
    assert!(!connects(&own) && !connects(&far), "at once");
    sleep(Duration::from_millis(1100));
    assert!(connects(&own), "to itself after a second");
    assert!(!connects(&far), "to another machine");
    expect(tcp_count(&one, "TWRecycled"), 1, "addresses had again");
    one.set("ipv4/tcp_tw_reuse", 1);
    assert!(connects(&far), "to another machine if that is allowed");
    one.set("ipv4/tcp_tw_reuse", 0);
    sleep(Duration::from_millis(1100));
    assert!(!connects(&own), "if it is not");

    // A program that asks for the port has it at once, if both say so.
    let to = must(own.local_addr(), "an address");
    let asks = |port| {
        let client = one.on(|| must(socket(AF_INET, SOCK_STREAM), "socket"));
        must(set_int(&client, SOL_SOCKET, SO_REUSEADDR, 1), "reuse");
        bind(&client, SocketAddr::from((Ipv4Addr::LOCALHOST, port)))?;
        connect(&client, to)?;
        let (mut server, _) = must(own.accept(), "accept");
        drop(client);
        must(server.read(&mut [0]), "the end");
        std::io::Result::Ok(())
    };
    let before = waiting(&one);
    for _ in 0..2 {
        must(asks(45001), "a port that the program chose");
        eventually("one closed", || waiting(&one) == before + 1);
    }
    must_fail(asks(45000), EADDRINUSE, "a port that the system chose");
}
