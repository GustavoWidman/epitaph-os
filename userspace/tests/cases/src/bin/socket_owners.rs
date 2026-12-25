//! Whose packets are for the rules of a filter: the user and group that a
//! program makes files with when it opens the socket, or when it accepts the
//! connection. What a connection sends before that, or after its program
//! closed it, is nobody's.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};

use cases::identity::{become_user, expect, isolated};
use cases::namespaces::{map_to_root, must, unshare, CLONE_NEWNET, CLONE_NEWUSER};
use cases::net::{set_int, SOL_SOCKET};
use cases::networks::{eventually, Machine};
use cases::nftables::*;
use cases::raw::{call, Sys};

const PORT: u16 = 7000;
const TCP: u8 = 6;
const UDP: u8 = 17;
const FIN: u8 = 1;
const SO_RCVBUF: i32 = 8;
const PR_SET_DUMPABLE: u64 = 4;
/// Who listens, who accepts, and who sends datagrams. The groups are ten more.
const LISTENER: u32 = 1001;
const ACCEPTER: u32 = 1002;
const SENDER: u32 = 1003;

/// Runs `body` as a thread that makes files as `user`, while its effective
/// user stays root.
fn makes_files_as<T>(user: u32, body: impl FnOnce() -> T) -> T {
    let set = |user: u32, group: u32| {
        must(call(Sys::setfsgid, [group.into()]), "setfsgid");
        must(call(Sys::setfsuid, [user.into()]), "setfsuid");
    };
    set(user, user + 10);
    let result = body();
    set(0, 0);
    result
}

/// Counts what leaves `machine` for each of the `users`, and all of it.
fn count_owners(machine: &Machine, users: &[u32]) {
    let mut batch = Batch::new()
        .table()
        .base("out", ("filter", OUTPUT, 0), ACCEPT);
    for (kind, protocol) in [("tcp", TCP), ("udp", UDP)] {
        batch = batch
            .counter(kind)
            .rule("out", &[from_port(protocol, PORT), count(kind)]);
    }
    batch = batch.counter("fin").rule(
        "out",
        &[from_port(TCP, PORT), with_flags(FIN), count("fin")],
    );
    for user in users {
        let [all, fins, group] = ["user", "fin", "group"].map(|kind| format!("{kind}{user}"));
        batch = batch
            .counter(&all)
            .counter(&fins)
            .counter(&group)
            .rule("out", &[by_user(*user), count(&all)])
            .rule("out", &[by_group(*user + 10), count(&group)])
            .rule(
                "out",
                &[
                    from_port(TCP, PORT),
                    with_flags(FIN),
                    by_user(*user),
                    count(&fins),
                ],
            );
    }
    batch.load(machine);
}

/// What `machine` sent from the port as `kind`, and how much of it was of each
/// of the owners.
fn sent(machine: &Machine, kind: &str) -> [u64; 3] {
    let of = |user: u32| {
        let mut count = 0;
        // One may leave between the two looks.
        eventually("as many packets of the group", || {
            count = packets(machine, &format!("user{user}"));
            packets(machine, &format!("group{user}")) == count
        });
        count
    };
    [packets(machine, kind), of(LISTENER), of(ACCEPTER)]
}

/// How many more there are than `before`.
fn since(now: [u64; 3], before: [u64; 3]) -> [u64; 3] {
    [0, 1, 2].map(|at| now[at] - before[at])
}

struct Network {
    client: Machine,
    server: Machine,
    listener: TcpListener,
}

impl Network {
    fn connect(&self) -> TcpStream {
        let stream = self.client.on(|| TcpStream::connect(("10.0.0.2", PORT)));
        must(stream, "a connection")
    }

    fn accept(&self) -> TcpStream {
        let accepted = makes_files_as(ACCEPTER, || self.listener.accept());
        must(accepted, "accept").0
    }

    fn sent(&self) -> [u64; 3] {
        sent(&self.server, "tcp")
    }

    fn fins(&self) -> (u64, u64) {
        let of = |name: &str| packets(&self.server, name);
        (of("fin"), of(&format!("fin{ACCEPTER}")))
    }
}

/// A connection from its handshake to its end.
fn life(net: &Network) {
    let start = net.sent();
    let mut client = net.connect();
    let greeted = net.sent();
    expect(since(greeted, start), [1, 1, 0], "the handshake");

    must(client.write_all(b"early"), "a write");
    eventually("an acknowledgement", || net.sent()[0] > greeted[0]);
    let waited = net.sent();
    let [all, listener, accepter] = since(waited, greeted);
    expect((listener, accepter), (0, 0), "owned before accept");

    let mut server = net.accept();
    let mut bytes = [0; 5];
    must(server.read_exact(&mut bytes), "a read");
    must(server.write_all(b"hello"), "a write");
    must(client.read_exact(&mut bytes), "a read");
    let answered = net.sent();
    let [_, listener, accepter] = since(answered, waited);
    expect(listener, 0, "of the listener after accept");
    expect(accepter >= 1, true, "of who accepted");
    expect(all >= 1, true, "acknowledgements");

    // The FIN leaves while the file closes, and what follows is nobody's.
    drop(server);
    expect(must(client.read(&mut bytes), "a read"), 0, "the end");
    let closed = net.sent();
    expect(since(closed, answered), [1, 0, 1], "a close");
    expect(net.fins(), (1, 1), "FINs");
    drop(client);
    eventually("the last acknowledgement", || net.sent()[0] > closed[0]);
    expect(since(net.sent(), closed), [1, 0, 0], "after the close");
}

/// A connection that is closed with data left to send.
fn full(net: &Network) {
    let mut client = net.connect();
    must(set_int(&client, SOL_SOCKET, SO_RCVBUF, 4096), "SO_RCVBUF");
    let mut server = net.accept();
    must(server.set_nonblocking(true), "nonblocking");
    let mut length = 0;
    // Until the other end takes no more for 100 ms: an acknowledgement that
    // waits for 40 ms makes room for more.
    let mut quiet = 0;
    while quiet < 50 {
        match server.write(&[7; 4096]) {
            Ok(written) => (length, quiet) = (length + written, 0),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(2));
                quiet += 1;
            }
            Err(error) => panic!("a write: {error}"),
        }
    }
    // The open socket probes a window that stays shut, first after 200 ms and
    // then after twice as long each time. So none comes between the count and
    // the close.
    let filled = net.sent();
    eventually("a probe", || net.sent()[2] > filled[2]);
    let before = net.sent();
    let fins = net.fins();
    drop(server);
    let mut data = Vec::new();
    must(client.read_to_end(&mut data), "a read");
    expect(data.len(), length, "bytes");
    let [all, listener, accepter] = since(net.sent(), before);
    expect(all > 4, true, "segments after the close");
    expect((listener, accepter), (0, 0), "owned after the close");
    expect(
        net.fins(),
        (fins.0 + 1, fins.1),
        "FINs of a full connection",
    );
}

fn datagrams(net: &Network) {
    let sender = net
        .server
        .on(|| makes_files_as(SENDER, || UdpSocket::bind(("10.0.0.2", PORT))));
    let sender = must(sender, "a socket");
    must(sender.send_to(b"hello", ("10.0.0.1", 9)), "a datagram");
    let of = |name: &str| packets(&net.server, &format!("{name}{SENDER}"));
    expect((of("user"), of("group")), (1, 1), "datagrams");
    expect(packets(&net.server, "udp"), 1, "all datagrams");
}

/// In a network of a user namespace, owners have the numbers of that.
fn named_by_namespace() {
    const USER: u32 = 1000;
    become_user(USER, USER, &[]);
    must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "dumpable");
    must(unshare(CLONE_NEWUSER | CLONE_NEWNET), "unshare");
    map_to_root(USER, USER);
    let machine = Machine::new();
    let mut batch = Batch::new()
        .table()
        .base("out", ("filter", OUTPUT, 0), ACCEPT);
    for (name, owner) in [
        ("root", by_user(0)),
        ("group", by_group(0)),
        ("outside", by_user(USER)),
    ] {
        batch = batch
            .counter(name)
            .rule("out", &[from_port(UDP, PORT), owner, count(name)]);
    }
    batch.load(&machine);
    let sender = machine.on(|| must(UdpSocket::bind(("127.0.0.1", PORT)), "a socket"));
    must(sender.send_to(b"hello", ("127.0.0.1", 9)), "a datagram");
    let counted = ["root", "group", "outside"].map(|name| packets(&machine, name));
    expect(counted, [1, 1, 0], "datagrams of the namespace's root");
}

fn main() {
    let (client, server) = (Machine::new(), Machine::new());
    client.join("up", &server, "up");
    client.address("up", "10.0.0.1/24");
    server.address("up", "10.0.0.2/24");
    let listener = server.on(|| makes_files_as(LISTENER, || TcpListener::bind(("10.0.0.2", PORT))));
    count_owners(&server, &[LISTENER, ACCEPTER, SENDER]);
    let net = Network {
        client,
        server,
        listener: must(listener, "a listener"),
    };
    life(&net);
    full(&net);
    datagrams(&net);
    isolated(named_by_namespace);
}
