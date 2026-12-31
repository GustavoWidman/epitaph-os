//! `SO_RCVLOWAT` of a TCP connection: a program that waits for more bytes is
//! left alone until they are there, or until it wants fewer.

use std::io::Read;
use std::net::TcpStream;
use std::sync::mpsc::{channel, Sender};
use std::thread::{scope, sleep};
use std::time::Duration;

use cases::identity::{expect, must};
use cases::net::*;
use cases::networks::eventually;
use cases::raw::{call, Sys};
use cases::tcp_peer::*;

const SO_RCVLOWAT: i32 = 18;
const POLLIN: i16 = 1;
const PIECE: usize = 40;
const PIECES: usize = 20;
/// More than all the pieces.
const MARK: usize = 1000;

fn main() {
    let scene = Scene::default();
    let listener = scene.listen();

    let (mut peer, mut stream) = scene.connect(&listener, 1);
    wants(&stream, MARK);
    waits(&stream, |thread| {
        let before = switches(thread);
        for _ in 0..PIECES {
            say(&mut peer, PIECE);
            sleep(Duration::from_millis(2));
        }
        expect(switches(thread), before, "how often it woke for too little");
        say(&mut peer, MARK - PIECES * PIECE);
    });
    let mut all = vec![0; MARK];
    must(stream.read_exact(&mut all), "all of it");

    waits(&stream, |_| {
        say(&mut peer, PIECE);
        sleep(SILENCE);
        wants(&stream, PIECE);
    });
    must(stream.read_exact(&mut all[..PIECE]), "the little there is");

    wants(&stream, MARK);
    waits(&stream, |_| {
        say(&mut peer, PIECE);
        sleep(SILENCE);
        peer.say(FIN | ACK, peer.seq, peer.stamp, &[]);
    });
    expect(
        must(stream.read_to_end(&mut all), "the end"),
        PIECE,
        "the rest",
    );
}

fn wants(stream: &TcpStream, bytes: usize) {
    let set = set_int(stream, SOL_SOCKET, SO_RCVLOWAT, bytes as i32);
    must(set, "SO_RCVLOWAT");
}

fn say(peer: &mut Peer<'_>, bytes: usize) {
    peer.say(PSH | ACK, peer.seq, peer.stamp, &vec![7; bytes]);
    peer.seq += bytes as u32;
}

/// Has a thread wait for something to read, which `make` is to end.
fn waits(stream: &TcpStream, make: impl FnOnce(i64)) {
    let wait = |tell: Sender<i64>| {
        let thread = must(call(Sys::gettid, []), "gettid");
        must(tell.send(thread as i64), "the number of the thread");
        poll_one(stream, POLLIN, PATIENCE.as_millis() as i32)
    };
    scope(|threads| {
        let (tell, told) = channel();
        let waiter = threads.spawn(move || wait(tell));
        let thread = must(told.recv(), "the number of the thread");
        eventually("a thread that waits", || state(thread) == "S");
        make(thread);
        let ready = must(waiter.join().unwrap(), "poll");
        expect(ready & POLLIN, POLLIN, "what the thread waited for");
    });
}

fn status(thread: i64, name: &str) -> String {
    let path = format!("/proc/self/task/{thread}/status");
    let status = must(std::fs::read_to_string(path), "the status of a thread");
    let line = status.lines().find_map(|line| line.strip_prefix(name));
    line.and_then(|line| line.split_whitespace().next())
        .unwrap_or_default()
        .to_string()
}

fn state(thread: i64) -> String {
    status(thread, "State:")
}

fn switches(thread: i64) -> String {
    status(thread, "voluntary_ctxt_switches:")
}
