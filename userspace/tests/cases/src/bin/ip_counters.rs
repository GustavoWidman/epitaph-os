//! Sending UDP to ourselves counts a transmit and a delivery in each family.
use std::{fs, net::UdpSocket};

fn value(file: &str, protocol: &str, name: &str) -> u64 {
    let text = fs::read_to_string(format!("/proc/net/{file}")).unwrap();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let mut fields = line.split_whitespace();
        if fields.next() == Some(protocol) {
            let index = fields.position(|field| field == name).unwrap();
            return lines
                .next()
                .unwrap()
                .split_whitespace()
                .nth(index + 1)
                .unwrap()
                .parse()
                .unwrap();
        }
        if protocol.is_empty() && line.split_whitespace().next() == Some(name) {
            return fields.next().unwrap().parse().unwrap();
        }
    }
    panic!("missing {protocol} {name}");
}

fn main() {
    for (addr, counters) in [
        (
            "127.0.0.1:0",
            [
                ("snmp", "Ip:", "OutTransmits"),
                ("snmp", "Udp:", "InDatagrams"),
                ("netstat", "IpExt:", "InNoECTPkts"),
            ],
        ),
        (
            "[::1]:0",
            [
                ("snmp6", "", "Ip6OutTransmits"),
                ("snmp6", "", "Udp6InDatagrams"),
                ("snmp6", "", "Ip6InNoECTPkts"),
            ],
        ),
    ] {
        let socket = UdpSocket::bind(addr).unwrap();
        let read = || counters.map(|(file, protocol, name)| value(file, protocol, name));
        let before = read();
        socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
        assert_eq!(socket.recv(&mut [0]).unwrap(), 1);
        for ((old, new), (_, _, name)) in before.into_iter().zip(read()).zip(counters) {
            assert!(new > old, "{name} went from {old} to {new}");
        }
    }
}
