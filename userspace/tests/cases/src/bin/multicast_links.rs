//! UDP memberships on a VLAN, a macvlan and a bridge over a veth pair.
use cases::{
    net::{poll_one, set_opt, POLLIN},
    networks::Machine,
};
use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};
fn configure(end: &Machine, kind: &str, n: u8) {
    let lower = end.index("wire").to_ne_bytes();
    let link = [(5, &lower[..])];
    let made = match kind {
        "bridge" => end.add(kind, "top", &[], &[]),
        "vlan" => end.add(kind, "top", &[(1, &37u16.to_ne_bytes())], &link),
        _ => end.add(kind, "top", &[(1, &4u32.to_ne_bytes())], &link),
    };
    assert_eq!(made, 0, "{kind}");
    if kind == "bridge" {
        assert_eq!(end.enslave("wire", "top"), 0);
    }
    end.raise("top");
    end.address("top", &format!("10.47.0.{n}/24"));
    end.address("top", &format!("fd47::{n}/64"));
}
fn main() {
    for kind in ["vlan", "macvlan", "bridge"] {
        let a = Machine::new();
        let b = Machine::new();
        a.join("wire", &b, "wire");
        configure(&a, kind, 1);
        configure(&b, kind, 2);
        for six in [false, true] {
            let any = if six { "[::]:0" } else { "0.0.0.0:0" };
            let tx = a.on(|| UdpSocket::bind(any).unwrap());
            let rx = b.on(|| UdpSocket::bind(any).unwrap());
            let port = rx.local_addr().unwrap().port();
            // Linux updates the multicast filter on a macvlan's lower
            // interface from a work queue. Let that run before the one send.
            let wait_for_filter = || {
                if kind == "macvlan" {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            };
            if six {
                let group = "ff12::fa".parse::<Ipv6Addr>().unwrap();
                rx.join_multicast_v6(&group, b.index("top") as u32).unwrap();
                set_opt(&tx, 41, 17, &a.index("top")).unwrap();
                wait_for_filter();
                tx.send_to(b"one", (group, port))
                    .unwrap_or_else(|error| panic!("{kind} IPv6 {six} {error}"));
            } else {
                let group = Ipv4Addr::new(239, 47, 0, 1);
                rx.join_multicast_v4(&group, &Ipv4Addr::new(10, 47, 0, 2))
                    .unwrap();
                set_opt(&tx, 0, 32, &[10, 47, 0, 1u8]).unwrap();
                wait_for_filter();
                tx.send_to(b"one", (group, port))
                    .unwrap_or_else(|error| panic!("{kind} IPv6 {six} {error}"));
            }
            assert_eq!(
                poll_one(&rx, POLLIN, 1000).unwrap(),
                POLLIN,
                "{kind}, IPv6 {six}"
            );
            let mut data = [0; 3];
            assert_eq!(rx.recv(&mut data).unwrap(), 3);
            assert_eq!(&data, b"one");
        }
    }
}
