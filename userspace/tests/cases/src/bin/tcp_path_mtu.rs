//! A connection sends smaller segments once a router says that its path takes no
//! larger ones, and larger ones again once that no longer holds.

use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::thread::sleep;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::net::*;
use cases::tcp_peer::*;

const TCP_MAXSEG: i32 = 2;
const FRAGMENTATION_NEEDED: u8 = 4;
/// The least that is believed.
const NARROW: u16 = 552;
/// The options of each segment.
const STAMP: i32 = 12;

fn main() {
    let scene = Scene::default();
    // Linux keeps what a router said for as long as this, and goes by it no
    // longer. Other kernels forget it when routes change.
    let expires = "/proc/sys/net/ipv4/route/mtu_expires";
    scene.machine.on(|| {
        let _ = fs::write(expires, "1");
    });
    let listener = scene.listen();
    let (mut peer, mut stream) = scene.connect(&listener, 1);
    let mss = |stream: &_| must(get_int(stream, IPPROTO_TCP, TCP_MAXSEG), "TCP_MAXSEG");
    let mut send = |peer: &mut Peer| {
        must(stream.write_all(b"one"), "write");
        let wanted = peer.ack;
        let heard = loop {
            let heard = peer.expect(ACK | PSH, "data");
            if heard.seq == wanted {
                break heard;
            }
        };
        (heard, mss(&stream))
    };
    let acknowledge = |peer: &mut Peer| {
        peer.ack = peer.ack.wrapping_add(3);
        peer.say(ACK, peer.seq, peer.stamp, &[]);
    };

    // What a peer takes that does not say.
    let (heard, before) = send(&mut peer);
    expect(
        before,
        536 - STAMP,
        "the segments of a peer that says nothing",
    );
    peer.refused(heard, FRAGMENTATION_NEEDED, NARROW);
    acknowledge(&mut peer);
    let (_, narrow) = send(&mut peer);
    expect(narrow, i32::from(NARROW) - 40 - STAMP, "on a narrow path");
    acknowledge(&mut peer);

    sleep(Duration::from_millis(1100));
    let elsewhere = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    scene.machine.routes("tun0", [elsewhere]);
    for _ in 0..2 {
        send(&mut peer);
        acknowledge(&mut peer);
    }
    expect(send(&mut peer).1, before, "on a path that is wide again");
}
