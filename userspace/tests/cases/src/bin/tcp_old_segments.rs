//! Segments with a timestamp from before the last one, to an open connection:
//! they count, and all but a reset change nothing.

use std::io::Read;

use cases::identity::{expect, must};
use cases::networks::*;
use cases::tcp_peer::*;

fn main() {
    let scene = Scene::default();
    let count = |name| tcp_count(&scene.machine, name);
    let listener = scene.listen();
    let (mut peer, mut stream) = scene.connect(&listener, 1);
    peer.stamp += 100_000;
    peer.say(ACK, peer.seq, peer.stamp, b"new");
    let mut read = [0; 8];
    expect(must(stream.read(&mut read), "read"), 3, "what is new");
    peer.seq += 3;
    peer.acknowledged("new data");
    // The read may tell of a larger window as well.
    while peer.hear(SILENCE).is_some() {}

    let old = peer.stamp - 50_000;
    peer.say(ACK, peer.seq, old, b"old");
    peer.acknowledged("old data");
    expect(count("PAWSEstab"), 1, "PAWSEstab");
    peer.say(ACK, peer.seq - 1, old, &[]);
    peer.silent("an acknowledgment that others overtook");
    expect(count("PAWSOldAck"), 1, "PAWSOldAck");
    expect(count("PAWSEstab"), 1, "PAWSEstab");

    peer.say(RST, peer.seq, old, &[]);
    peer.is_gone("the connection after a reset");
    expect(count("PAWSEstab"), 1, "PAWSEstab");
}
