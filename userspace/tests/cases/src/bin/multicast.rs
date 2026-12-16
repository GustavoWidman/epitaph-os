//! Shared UDP ports, source selection and per-interface memberships.
use cases::{net::*, networks::Machine};
use std::{
    fs,
    net::{Ipv4Addr, Ipv6Addr, UdpSocket},
};

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 42, 0, 7);
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const PORT: u16 = 30125;

fn receiver() -> UdpSocket {
    let fd = socket(AF_INET, SOCK_DGRAM).unwrap();
    set_int(&fd, SOL_SOCKET, SO_REUSEADDR, 1).unwrap();
    bind(&fd, ([0, 0, 0, 0], PORT).into()).unwrap();
    UdpSocket::from(fd)
}

fn check(socket: &UdpSocket, expect: bool) {
    let ready = poll_one(socket, POLLIN, if expect { 1000 } else { 10 }).unwrap();
    assert_eq!(ready != 0, expect);
    if expect {
        let mut data = [0; 16];
        let n = socket.recv(&mut data).unwrap();
        assert_eq!(&data[..n], b"group");
    }
}

fn loopback() {
    let a = receiver();
    let b = receiver();
    let other = receiver();
    let sender = UdpSocket::bind((LOCAL, 0)).unwrap();
    for (opt, default) in [(33, 1), (34, 1), (49, 1)] {
        assert_eq!(get_int(&sender, 0, opt).unwrap(), default);
        set_opt(&sender, 0, opt, &0u8).unwrap();
        assert_eq!(get_int(&sender, 0, opt).unwrap(), 0);
        set_int(&sender, 0, opt, default).unwrap();
    }
    set_opt(&sender, 0, 32, &LOCAL.octets()).unwrap();
    assert_eq!(get_opt::<[u8; 4]>(&sender, 0, 32).unwrap(), LOCAL.octets());
    let send = || sender.send_to(b"group", (GROUP, PORT)).unwrap();
    a.join_multicast_v4(&GROUP, &LOCAL).unwrap();
    assert_eq!(
        a.join_multicast_v4(&GROUP, &LOCAL)
            .unwrap_err()
            .raw_os_error(),
        Some(98)
    );
    let request = [GROUP.octets(), LOCAL.octets(), LOCAL.octets()];
    set_opt(&b, 0, 39, &request).unwrap();
    send();
    for s in [&a, &b, &other] {
        check(s, true);
    }
    set_int(&other, 0, 49, 0).unwrap();
    set_opt(&a, 0, 38, &request).unwrap();
    send();
    check(&b, true);
    check(&other, false);
    check(&a, false);
    assert!(fs::read_to_string("/proc/net/mcfilter")
        .unwrap()
        .contains("0xef2a0007"));
    set_opt(&a, 0, 37, &request).unwrap();
    set_opt(&b, 0, 40, &request).unwrap();
    set_int(&b, 0, 49, 0).unwrap();
    send();
    check(&a, true);
    check(&b, false);
    let listed = || {
        fs::read_to_string("/proc/net/igmp")
            .unwrap()
            .contains("07002AEF")
    };
    assert!(listed());
    drop(a);
    assert!(!listed());
    send();
    check(&other, false);
    let req = [GROUP.octets(), [0; 4], 1u32.to_ne_bytes()];
    set_opt(&other, 0, 35, &req).unwrap();
    set_opt(&other, 0, 36, &req).unwrap();
    assert_eq!(
        set_opt(&other, 0, 36, &req).unwrap_err().raw_os_error(),
        Some(99)
    );
}

fn link() {
    let a = Machine::new();
    let b = Machine::new();
    a.join("a", &b, "b");
    a.address("a", "10.4.0.1/24");
    b.address("b", "10.4.0.2/24");
    a.address("a", "fd23::1/64");
    b.address("b", "fd23::2/64");
    let (i, j) = (a.index("a"), b.index("b"));
    let v6: Ipv6Addr = "ff12::ace".parse().unwrap();
    for six in [false, true] {
        let any = if six { "::" } else { "0.0.0.0" };
        let sender = a.on(|| UdpSocket::bind((any, 0)).unwrap());
        let local = a.on(|| UdpSocket::bind((any, PORT)).unwrap());
        let remote = b.on(|| UdpSocket::bind((any, PORT)).unwrap());
        let (level, looping) = if six {
            assert_eq!(get_int(&sender, 0, 49).unwrap(), 0);
            assert_eq!(get_int(&sender, 41, 29).unwrap(), 1);
            set_int(&sender, 0, 49, 1).unwrap();
            assert_eq!(get_int(&sender, 0, 49).unwrap(), 1);
            for (s, index) in [(&local, i), (&remote, j)] {
                s.join_multicast_v6(&v6, index as u32).unwrap();
            }
            set_int(&sender, 41, 17, i).unwrap();
            assert_eq!(get_int(&sender, 41, 17).unwrap(), i);
            (41, 19)
        } else {
            local
                .join_multicast_v4(&GROUP, &Ipv4Addr::new(10, 4, 0, 1))
                .unwrap();
            remote
                .join_multicast_v4(&GROUP, &Ipv4Addr::new(10, 4, 0, 2))
                .unwrap();
            set_opt(&sender, 0, 32, &[0, 0, i]).unwrap();
            (0, 34)
        };
        let to = if six {
            std::net::SocketAddr::from((v6, PORT))
        } else {
            (GROUP, PORT).into()
        };
        for on in [0, 1] {
            set_int(&sender, level, looping, on).unwrap();
            assert_eq!(get_int(&sender, level, looping).unwrap(), on);
            sender.send_to(b"group", to).unwrap();
            check(&remote, true);
            check(&local, on != 0);
        }
    }
}

fn main() {
    loopback();
    link();
}
