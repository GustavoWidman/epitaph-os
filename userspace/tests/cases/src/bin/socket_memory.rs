//! Memory charged to unread UDP datagrams appears in sockstat.
use std::{
    fs,
    net::UdpSocket,
    thread,
    time::{Duration, Instant},
};

fn pages() -> u64 {
    let text = fs::read_to_string("/proc/net/sockstat").unwrap();
    let udp = text.lines().find(|line| line.starts_with("UDP:")).unwrap();
    udp.split_once("mem ").unwrap().1.trim().parse().unwrap()
}

fn main() {
    let before = pages();
    let sockets: Vec<_> = (0..32)
        .map(|_| {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let dst = socket.local_addr().unwrap();
            for _ in 0..8 {
                socket.send_to(&[1; 8192], dst).unwrap();
            }
            socket
        })
        .collect();
    let full = pages();
    assert!(full > before, "{before} -> {full}");
    drop(sockets);
    // Linux may defer freeing the socket until after a grace period.
    let deadline = Instant::now() + Duration::from_secs(2);
    while pages() >= full {
        assert!(Instant::now() < deadline, "still holding {full} pages");
        thread::sleep(Duration::from_millis(10));
    }
}
