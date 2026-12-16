//! Read the reports sent to a TUN peer. A query from an older router
//! changes both the response and the next leave.
use cases::{
    networks::Machine,
    tunnel::{checksum, Tunnel, IFF_NO_PI, IFF_TUN},
};
use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};

fn main() {
    let host = Machine::new();
    let tunnel = host.on(|| Tunnel::new("groups", IFF_TUN | IFF_NO_PI));
    host.raise("groups");
    host.address("groups", "10.1.2.1/24");
    host.address("groups", "fd44::1/64");
    let socket = host.on(|| UdpSocket::bind("0.0.0.0:0").unwrap());
    let local = Ipv4Addr::new(10, 1, 2, 1);
    let group = Ipv4Addr::new(239, 10, 11, 12);
    socket.join_multicast_v4(&group, &local).unwrap();
    let report = |record| {
        let packet = tunnel.read_until(|p| {
            p.len() >= 40
                && p[9] == 2
                && p[24] == 0x22
                && p[32] == record
                && p[36..40] == group.octets()
        });
        assert_eq!(&packet[16..20], &[224, 0, 0, 22]);
        assert_eq!(packet[8], 1);
        assert_eq!(checksum(&packet[..24]), 0);
        assert_eq!(checksum(&packet[24..]), 0);
    };
    report(4);
    socket.leave_multicast_v4(&group, &local).unwrap();
    report(3);
    socket.join_multicast_v4(&group, &local).unwrap();
    report(4);
    let mut query = [
        0x46, 0xc0, 0, 32, 0, 0, 0, 0, 1, 2, 0, 0, 10, 1, 2, 2, 224, 0, 0, 1, 148, 4, 0, 0, 0x11,
        1, 0, 0, 0, 0, 0, 0,
    ];
    let sum = checksum(&query[..24]);
    query[10..12].copy_from_slice(&sum.to_be_bytes());
    let sum = checksum(&query[24..]);
    query[26..28].copy_from_slice(&sum.to_be_bytes());
    tunnel.write(&query).unwrap();
    let legacy = |kind| {
        let packet = tunnel.read_until(|p| {
            p.len() >= 32 && p[9] == 2 && p[24] == kind && p[28..32] == group.octets()
        });
        assert_eq!(checksum(&packet[24..]), 0);
    };
    legacy(0x16);
    drop(socket);
    legacy(0x17);

    let socket = host.on(|| UdpSocket::bind("[::]:0").unwrap());
    let group: Ipv6Addr = "ff12::1234".parse().unwrap();
    let index = host.index("groups") as u32;
    socket.join_multicast_v6(&group, index).unwrap();
    let mld = |record| {
        let packet = tunnel.read_until(|p| {
            p.len() >= 76
                && p[0] >> 4 == 6
                && p[48] == 143
                && p[56..]
                    .windows(20)
                    .any(|r| r[0] == record && r[4..] == group.octets())
        });
        assert_eq!(packet[7], 1);
        assert_eq!(&packet[40..46], &[58, 0, 5, 2, 0, 0]);
    };
    mld(4);
    drop(socket);
    mld(3);
}
