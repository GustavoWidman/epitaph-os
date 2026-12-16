//! Timer wakeups raise interrupt counts. Loopback traffic runs receive work.
use std::{fs, net::UdpSocket, thread, time::Duration};

fn value(path: &str, row: &str) -> u64 {
    let text = fs::read_to_string(path).unwrap();
    let mut fields = text
        .lines()
        .find(|line| line.split_whitespace().next() == Some(row))
        .unwrap()
        .split_whitespace()
        .skip(1);
    if path == "/proc/stat" {
        fields.next().unwrap().parse().unwrap()
    } else {
        fields.map(|n| n.parse::<u64>().unwrap()).sum()
    }
}

fn sample() -> [u64; 5] {
    let hard = fs::read_to_string("/proc/interrupts").unwrap();
    let cpus = hard.lines().next().unwrap().split_whitespace().count();
    let total = hard
        .lines()
        .skip(1)
        .flat_map(|line| {
            line.split_whitespace()
                .skip(1)
                .take(cpus)
                .filter_map(|n| n.parse::<u64>().ok())
        })
        .sum();
    let processed = fs::read_to_string("/proc/net/softnet_stat")
        .unwrap()
        .lines()
        .map(|line| u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap())
        .sum();
    [
        processed,
        total,
        value("/proc/stat", "intr"),
        value("/proc/stat", "softirq"),
        value("/proc/softirqs", "NET_RX:"),
    ]
}

fn main() {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let before = sample();
    for _ in 0..16 {
        thread::sleep(Duration::from_millis(3));
        sock.send_to(b"x", sock.local_addr().unwrap()).unwrap();
        sock.recv(&mut [0]).unwrap();
    }
    let after = sample();
    assert!(
        before.iter().zip(&after).all(|(a, b)| b > a),
        "{before:?} -> {after:?}"
    );
}
