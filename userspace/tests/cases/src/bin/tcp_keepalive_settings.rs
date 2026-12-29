//! The keepalive times of a network namespace, which count for the sockets that
//! did not set their own, from then on and not only for new ones.

use std::fs;
use std::io::Read;
use std::net::TcpStream;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::net::*;
use cases::networks::*;
use cases::raw::EINVAL;
use cases::tcp_peer::*;
use cases::turns::is_epitaph;

const ETIMEDOUT: i32 = 110;

const SETTINGS: [(&str, i32, i32); 3] = [
    ("tcp_keepalive_time", TCP_KEEPIDLE, 7200),
    ("tcp_keepalive_intvl", TCP_KEEPINTVL, 75),
    ("tcp_keepalive_probes", TCP_KEEPCNT, 9),
];

/// Each part waits for seconds.
fn main() {
    at_once(&[("settings", settings), ("no_time", no_time)]);
}

fn settings() {
    let scene = Scene::default();
    let machine = &scene.machine;
    let listener = scene.listen();
    let (peer, mut stream) = scene.connect(&listener, 1);
    let (_other, own) = scene.connect(&listener, 2);
    must(set_int(&own, IPPROTO_TCP, TCP_KEEPIDLE, 50), "an own time");
    let says = |stream: &TcpStream, option| must(get_int(stream, IPPROTO_TCP, option), "an option");
    for (name, option, default) in SETTINGS {
        let setting = format!("ipv4/{name}");
        expect(machine.get(&setting), default.to_string(), name);
        expect(says(&stream, option), default, name);
        let path = format!("/proc/sys/net/{setting}");
        let wrong = machine.on(|| fs::write(&path, i32::MAX.to_string()));
        expect(wrong.unwrap_err().raw_os_error(), Some(EINVAL), name);
    }
    machine.set("ipv4/tcp_keepalive_time", 1);
    let start = Instant::now();
    must(
        set_int(&stream, SOL_SOCKET, SO_KEEPALIVE, 1),
        "SO_KEEPALIVE",
    );
    // The connection goes by these too, which come after its timer was set.
    for (name, value) in [("intvl", 1), ("probes", 2)] {
        machine.set(&format!("ipv4/tcp_keepalive_{name}"), value);
    }
    for ((name, option, default), value) in SETTINGS.into_iter().zip([1, 1, 2]) {
        expect(says(&stream, option), value, name);
        let elsewhere = Machine::new().get(&format!("ipv4/{name}"));
        expect(elsewhere, default.to_string(), "another namespace");
    }
    expect(says(&own, TCP_KEEPIDLE), 50, "a time of its own");

    for number in 1..=2 {
        let probe = peer.expect(ACK, "a probe");
        expect(probe.seq, peer.ack.wrapping_sub(1), "where it is");
        let least = Duration::from_millis(number * 1000 - 100);
        assert!(start.elapsed() >= least, "probe {number} came too soon");
    }
    peer.expect(RST | ACK, "the end after two");
    let error = stream.read(&mut [0]).unwrap_err();
    expect(
        error.raw_os_error(),
        Some(ETIMEDOUT),
        "what the program hears",
    );
}

/// Times of 0 do not keep the machine busy with a peer that answers, nor with
/// one that does not.
fn no_time() {
    let scene = Scene::default();
    let listener = scene.listen();
    let (peer, stream) = scene.connect(&listener, 1);
    for (name, value) in [("time", 0), ("intvl", 0), ("probes", 255)] {
        let name = format!("ipv4/tcp_keepalive_{name}");
        scene.machine.set(&name, value);
        expect(scene.machine.get(&name), value.to_string(), &name);
    }
    for option in [TCP_KEEPIDLE, TCP_KEEPINTVL] {
        let time = must(get_int(&stream, IPPROTO_TCP, option), "an option");
        expect(time, 0, "what the socket says");
    }
    must(
        set_int(&stream, SOL_SOCKET, SO_KEEPALIVE, 1),
        "SO_KEEPALIVE",
    );
    let until = Instant::now() + Duration::from_millis(3500);
    let mut probes = 0;
    while let Some(probe) = peer.hear(until.saturating_duration_since(Instant::now())) {
        expect(probe.flags & !ACK & !RST, 0, "a probe, or the end");
        probes += 1;
        if probes == 1 {
            peer.say(ACK, peer.seq, peer.stamp, &[]);
        }
    }
    // Linux sends one with each tick.
    let most = if is_epitaph() { 3 } else { usize::MAX };
    assert!((1..=most).contains(&probes), "{probes} probes");
}
