//! Rules of nftables: a batch changes all it says or nothing, and packets go
//! by either the old rules or the new. Chains of a hook run in their order,
//! the sender of a packet learns that a rule dropped it, and only who
//! administers a network changes what passes there.

use std::io::ErrorKind;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use cases::identity::{become_user, expect, isolated, takes_capability, CAP_NET_ADMIN};
use cases::namespaces::{map_to_root, must, unshare, CLONE_NEWNET, CLONE_NEWUSER};
use cases::netlink::{self, NLM_F_EXCL};
use cases::networks::{eventually, Machine};
use cases::nftables::*;
use cases::raw::{call, Sys, EEXIST, EINVAL, ENOENT, EPERM};

const PR_SET_DUMPABLE: u64 = 4;
const ERESTART: i32 = 85;
const EMLINK: i32 = 31;
const UDP: u8 = 17;
const FILTER_INPUT: (&str, u32, i32) = ("filter", INPUT, 0);
const FILTER_OUTPUT: (&str, u32, i32) = ("filter", OUTPUT, 0);

/// A socket of `machine` on its loopback interface.
fn socket(machine: &Machine, port: u16) -> UdpSocket {
    let socket = must(
        machine.on(|| UdpSocket::bind(("127.0.0.1", port))),
        "a socket",
    );
    let timeout = Some(Duration::from_secs(3));
    must(socket.set_read_timeout(timeout), "a timeout");
    socket
}

fn batches() {
    let machine = Machine::new();
    let netlink = open(&machine);
    let before = generation(&machine);
    expect(Batch::new().table().send(&netlink), vec![0], "a table");
    expect(generation(&machine), before + 1, "the generation");
    let again = Batch::new().message(NEW_TABLE, NLM_F_EXCL, &[(1, b"tests\0")]);
    expect(again.send(&netlink), vec![EEXIST], "the table once more");

    // One message that cannot be spoils the others.
    let half = Batch::new()
        .chain("some")
        .rule("none", &[verdict(DROP, "")])
        .chain("more");
    expect(half.send(&netlink), vec![0, ENOENT, 0], "half a batch");
    let rest = Batch::new().rule("some", &[verdict(DROP, "")]);
    expect(rest.send(&netlink), vec![ENOENT], "a chain of half a batch");
    expect(
        generation(&machine),
        before + 1,
        "the generation after that",
    );

    let late = Batch::new().of(before).chain("late");
    expect(
        late.send(&netlink),
        vec![ERESTART],
        "a batch that comes late",
    );
    let alone = netlink::Request::new(10 << 8, 4, 5, &[INET, 0, 0, 0]).attr(1, b"alone\0");
    let code = netlink::ask(&netlink, alone, 10 << 8, 5);
    expect(code, -EINVAL, "a table without a batch");

    // Jumps go no deeper than 16 chains, and not around.
    let circle = Batch::new()
        .chain("one")
        .chain("two")
        .base("first", FILTER_INPUT, ACCEPT)
        .rule("first", &[verdict(JUMP, "one")])
        .rule("one", &[verdict(JUMP, "two")])
        .rule("two", &[verdict(JUMP, "one")]);
    let errors = circle.send(&netlink);
    expect(errors.contains(&EMLINK), true, "jumps around");
}

/// Chains run by priority, and of two with the same the newer one first.
fn order() {
    let machine = Machine::new();
    let mut batch = Batch::new().table();
    for mark in ["1", "2", "3"] {
        batch = batch.counter(mark);
    }
    batch
        .base("last", ("filter", INPUT, 20), ACCEPT)
        .rule("last", &[marked(1), count("1")])
        .rule("last", &[marked(2), count("2")])
        .rule("last", &[marked(3), count("3")])
        .base("older", ("filter", INPUT, 10), ACCEPT)
        .rule("older", &[mark(1)])
        .base("newer", ("filter", INPUT, 10), ACCEPT)
        .rule("newer", &[mark(2)])
        .base("earlier", ("filter", INPUT, 5), ACCEPT)
        .rule("earlier", &[mark(3)])
        .load(&machine);
    let (one, two) = (socket(&machine, 1), socket(&machine, 2));
    must(one.send_to(b"a", "127.0.0.1:2"), "a datagram");
    must(two.recv(&mut [0; 8]), "a datagram");
    let seen = ["1", "2", "3"].map(|mark| packets(&machine, mark));
    expect(seen, [1, 0, 0], "the marks that stayed");
}

/// What the sender of a datagram hears of the rule that stops it.
fn verdicts() {
    let machine = Machine::new();
    Batch::new()
        .table()
        .base("out", FILTER_OUTPUT, ACCEPT)
        .rule("out", &[to_port(UDP, 11), verdict(DROP, "")])
        .rule("out", &[to_port(UDP, 12), reject()])
        .base("in", FILTER_INPUT, ACCEPT)
        .rule("in", &[to_port(UDP, 13), verdict(DROP, "")])
        .rule("in", &[to_port(UDP, 14), reject()])
        .load(&machine);
    let sent = |port: u16| {
        let sender = socket(&machine, 0);
        must(sender.connect(("127.0.0.1", port)), "a connected socket");
        let sent = sender.send(b"a").err();
        must(
            sender.set_read_timeout(Some(Duration::from_millis(50))),
            "a timeout",
        );
        let heard = sender.recv(&mut [0; 8]).err();
        (
            sent.and_then(|error| error.raw_os_error()),
            heard.map(|error| error.kind()),
        )
    };
    let (silence, refused) = (
        Some(ErrorKind::WouldBlock),
        Some(ErrorKind::ConnectionRefused),
    );
    expect(
        sent(11),
        (Some(EPERM), silence),
        "one dropped on its way out",
    );
    expect(sent(12).1, refused, "one rejected on its way out");
    expect(sent(13), (None, silence), "one dropped on its way in");
    expect(sent(14), (None, refused), "one rejected on its way in");
}

/// A stream of a machine to itself comes by every hook on its way.
fn loopback() {
    let machine = Machine::new();
    let hooks = [
        ("output", OUTPUT),
        ("postrouting", POSTROUTING),
        ("prerouting", PREROUTING),
        ("input", INPUT),
    ];
    let mut batch = Batch::new().table();
    for (name, hook) in hooks {
        batch = batch
            .counter(name)
            .base(name, ("filter", hook, 0), ACCEPT)
            .rule(name, &[count(name)]);
    }
    batch.load(&machine);
    machine.streams(&machine, "127.0.0.1", 1 << 20);
    eventually("packets in every hook", || {
        let [output, postrouting, prerouting, input] =
            hooks.map(|(name, _)| packets(&machine, name));
        output > 4 && output == postrouting && prerouting >= output && input == prerouting
    });
    // Without rules it goes the short way.
    Batch::new().forget().load(&machine);
    machine.streams(&machine, "127.0.0.1", 1 << 20);
}

/// Datagrams cross while the rules that let them are replaced over and over:
/// none is lost, and none that may not pass does. Linux keeps that up only
/// for chains that stay, so only their rules change.
fn replacing() {
    let machine = Machine::new();
    let rules = |batch: Batch| {
        batch
            .rule("in", &[protocol(UDP), verdict(JUMP, "open")])
            .rule("open", &[to_port(UDP, 21), verdict(ACCEPT, "")])
    };
    let chains = Batch::new().table().base("in", FILTER_INPUT, DROP);
    rules(chains.chain("open")).load(&machine);
    let (open_port, closed_port) = (socket(&machine, 21), socket(&machine, 22));
    let sender = socket(&machine, 0);
    let (done, crossed) = (AtomicBool::new(false), AtomicUsize::new(0));
    let netlink = open(&machine);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                must(sender.send_to(b"no", "127.0.0.1:22"), "a datagram");
                must(sender.send_to(b"yes", "127.0.0.1:21"), "a datagram");
                must(open_port.recv(&mut [0; 8]), "a datagram that may pass");
                crossed.fetch_add(1, Ordering::Relaxed);
            }
        });
        for _ in 0..100 {
            let errors = rules(Batch::new().flush("in").flush("open")).send(&netlink);
            expect(errors, vec![0; 4], "new rules");
        }
        let after = crossed.load(Ordering::Relaxed) + 100;
        eventually("more datagrams", || crossed.load(Ordering::Relaxed) > after);
        done.store(true, Ordering::Relaxed);
    });
    must(
        closed_port.set_nonblocking(true),
        "a socket that does not wait",
    );
    let passed = closed_port.recv(&mut [0; 8]).is_ok();
    expect(passed, false, "one that may not pass passed");
}

fn rights() {
    let made = || match Batch::new()
        .table()
        .send(&netlink::open_of(NETLINK_NETFILTER, 0))[0]
    {
        0 => Ok(0),
        error => Err(error),
    };
    takes_capability(("a table", &[CAP_NET_ADMIN], EPERM, &made), || {});
    let gone = Batch::new()
        .forget()
        .send(&netlink::open_of(NETLINK_NETFILTER, 0));
    expect(gone, vec![0], "the table away");

    // Whoever makes a network has rules of their own there.
    isolated(|| {
        become_user(1000, 1000, &[]);
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "dumpable");
        must(unshare(CLONE_NEWUSER | CLONE_NEWNET), "unshare");
        map_to_root(1000, 1000);
        expect(made(), Ok(0), "a table in a network of one's own");
    });
    let left = Batch::new()
        .forget()
        .send(&netlink::open_of(NETLINK_NETFILTER, 0));
    expect(left, vec![ENOENT], "that table here");
}

fn main() {
    let parts: [(&str, fn()); 6] = [
        ("batches", batches),
        ("order", order),
        ("verdicts", verdicts),
        ("loopback", loopback),
        ("replacing", replacing),
        ("rights", rights),
    ];
    for (name, part) in parts {
        let start = std::time::Instant::now();
        part();
        println!("{name}: {} ms", start.elapsed().as_millis());
    }
}
