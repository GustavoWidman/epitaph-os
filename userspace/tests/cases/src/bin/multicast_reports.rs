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

    // A zero response code identifies an IGMPv1 querier. Join after
    // hearing it so the unsolicited report uses the old format. It is a
    // switch that has no address.
    query[10..16].fill(0);
    let sum = checksum(&query[..24]);
    query[10..12].copy_from_slice(&sum.to_be_bytes());
    query[25..28].fill(0);
    let sum = checksum(&query[24..]);
    query[26..28].copy_from_slice(&sum.to_be_bytes());
    tunnel.write(&query).unwrap();
    let socket = host.on(|| UdpSocket::bind("0.0.0.0:0").unwrap());
    socket.join_multicast_v4(&group, &local).unwrap();
    legacy(0x12);
    drop(socket);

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

    let socket = host.on(|| UdpSocket::bind("[::]:0").unwrap());
    socket.join_multicast_v6(&group, index).unwrap();
    mld(4);
    // MLDv1 general query, including the hop-by-hop router alert.
    let mut query = [0u8; 72];
    query[..8].copy_from_slice(&[0x60, 0, 0, 0, 0, 32, 0, 1]);
    query[8..24].copy_from_slice(&"fe80::2".parse::<Ipv6Addr>().unwrap().octets());
    query[24..40].copy_from_slice(&"ff02::1".parse::<Ipv6Addr>().unwrap().octets());
    query[40..48].copy_from_slice(&[58, 0, 5, 2, 0, 0, 1, 0]);
    query[48] = 130;
    query[53] = 100;
    let icmp_sum = |packet: &[u8]| {
        checksum(&[&packet[8..40], &[0, 0, 0, 24, 0, 0, 0, 58], &packet[48..]].concat())
    };
    let sum = icmp_sum(&query);
    query[50..52].copy_from_slice(&sum.to_be_bytes());
    tunnel.write(&query).unwrap();
    let old_mld = |kind| {
        let packet = tunnel.read_until(|p| {
            p.len() == 72 && p[0] >> 4 == 6 && p[48] == kind && p[56..] == group.octets()
        });
        assert_eq!(icmp_sum(&packet), 0);
    };
    old_mld(131);
    drop(socket);
    old_mld(132);
}
