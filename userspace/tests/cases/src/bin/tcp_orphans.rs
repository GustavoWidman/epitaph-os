//! Connections that no program has any more, whose peer does not acknowledge
//! the end: they try again only so often.

use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::thread::sleep;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::raw::EINVAL;
use cases::tcp_peer::*;

const RETRIES: &str = "ipv4/tcp_orphan_retries";

fn main() {
    let scene = Scene::default();
    retries(&scene);
}

/// A connection that its program closed with data on its way, or without any,
/// and whose peer says nothing.
fn left<'a>(scene: &'a Scene, listener: &TcpListener, port: u16, data: bool) -> Peer<'a> {
    let (peer, mut stream) = scene.connect(listener, port);
    if data {
        must(stream.write_all(b"data"), "write");
    }
    drop(stream);
    peer
}

fn retries(scene: &Scene) {
    let machine = &scene.machine;
    expect(&machine.get(RETRIES)[..], "0", RETRIES);
    let path = format!("/proc/sys/net/{RETRIES}");
    for wrong in ["-1", "256"] {
        let error = machine.on(|| fs::write(&path, wrong)).unwrap_err();
        expect(error.raw_os_error(), Some(EINVAL), wrong);
    }
    let listener = scene.listen();
    let (kept, mut stream) = scene.connect(&listener, 1);
    must(stream.write_all(b"data"), "write");
    let two = [(2, true), (3, false)].map(|(port, data)| left(scene, &listener, port, data));
    // They go on for more than a minute.
    sleep(Duration::from_secs(2));
    for peer in &two {
        assert!(peer.listed().is_some(), "eight tries take longer");
    }
    // The next try is the last.
    machine.set(RETRIES, 1);
    for peer in &two {
        peer.is_gone("a connection after its tries");
    }
    assert!(kept.listed().is_some(), "one that a program has");
    machine.set(RETRIES, 0);
    kept.say(RST | ACK, kept.seq, kept.stamp, &[]);
    kept.is_gone("one that the peer reset");
}
