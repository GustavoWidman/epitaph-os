//! What routers say of an open connection: that a segment did not get there does
//! not end it, but `SO_ERROR` tells it, and it is why the connection ends if the
//! peer does not answer any more.

use std::io::Write;
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::net::*;
use cases::tcp_peer::*;

const TCP_USER_TIMEOUT: i32 = 18;
const EHOSTUNREACH: i32 = 113;
const NET_UNREACHABLE: u8 = 0;
const HOST_UNREACHABLE: u8 = 1;
const ENETUNREACH: i32 = 101;

fn error_of(socket: &impl AsRawFd) -> i32 {
    must(get_int(socket, SOL_SOCKET, SO_ERROR), "SO_ERROR")
}

fn main() {
    let scene = Scene::default();
    let listener = scene.listen();
    let (mut peer, mut stream) = scene.connect(&listener, 1);
    must(stream.write_all(b"one"), "write");
    let heard = peer.expect(ACK | PSH, "data");
    let mut old = heard;
    old.seq = old.seq.wrapping_sub(100);
    peer.refused(old, HOST_UNREACHABLE, 0);
    expect(error_of(&stream), 0, "after what it never sent");
    peer.refused(heard, HOST_UNREACHABLE, 0);
    expect(error_of(&stream), EHOSTUNREACH, "after a router's message");
    expect(error_of(&stream), 0, "once it was told");
    let events = must(poll_one(&stream, POLLIN | POLLOUT, 0), "poll");
    expect(events, POLLOUT, "a connection that goes on");

    // What is acknowledged got there.
    peer.refused(heard, HOST_UNREACHABLE, 0);
    peer.ack = heard.seq.wrapping_add(3);
    peer.say(ACK, peer.seq, peer.stamp, &[]);
    must(stream.write_all(b"two"), "write");
    while peer.expect(ACK | PSH, "more data").seq != peer.ack {}
    expect(error_of(&stream), 0, "after an answer");

    let timeout = set_int(&stream, IPPROTO_TCP, TCP_USER_TIMEOUT, 500);
    must(timeout, "TCP_USER_TIMEOUT");
    let mut heard = heard;
    heard.seq = peer.ack;
    peer.refused(heard, NET_UNREACHABLE, 0);
    let events = must(poll_one(&stream, POLLIN, 5000), "poll");
    expect(events & POLLERR, POLLERR, "the end of the connection");
    expect(error_of(&stream), ENETUNREACH, "why it ended");
}
