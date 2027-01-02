use autofs::packet::{Asked, Kind, Packet, Requester, SIZE};

const PACKET: Packet = Packet {
    kind: Kind::Missing,
    is_indirect: false,
    token: 7,
    dev: 0x2a,
    ino: 0x1_0000_0002,
    requester: Requester {
        uid: 1000,
        gid: 100,
        pid: 812,
        tgid: 811,
    },
    name: b"0000000000000042",
};

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// The offsets are those of `struct autofs_v5_packet`.
#[test]
fn a_packet_is_laid_out_as_the_daemon_reads_it() {
    let bytes = PACKET.encode();
    assert_eq!(bytes.len(), 304);
    let words = [0, 4, 8, 12, 24, 28, 32, 36, 40].map(|at| word(&bytes, at));
    assert_eq!(words, [5, 5, 7, 0x2a, 1000, 100, 812, 811, 16]);
    let ino = u64::from_ne_bytes(bytes[16..24].try_into().unwrap());
    assert_eq!(ino, 0x1_0000_0002);
    assert_eq!(&bytes[44..61], b"0000000000000042\0");
    assert!(bytes[60..].iter().all(|&byte| byte == 0));
}

#[test]
fn an_expiry_has_a_type_of_its_own() {
    let kind = Kind::Expire;
    assert_eq!(word(&Packet { kind, ..PACKET }.encode(), 4), 6);
}

#[test]
fn an_indirect_autofs_has_types_of_its_own() {
    for (kind, number) in [(Kind::Missing, 3), (Kind::Expire, 4)] {
        let packet = Packet {
            kind,
            is_indirect: true,
            name: b"home",
            ..PACKET
        };
        let bytes = packet.encode();
        assert_eq!((word(&bytes, 4), word(&bytes, 40)), (number, 4));
        assert_eq!(&bytes[44..49], b"home\0");
        assert_eq!(Asked::decode(&bytes), None);
    }
}

#[test]
fn a_long_name_leaves_room_for_its_zero() {
    let bytes = Packet {
        name: &[b'x'; 400],
        ..PACKET
    }
    .encode();
    assert_eq!(word(&bytes, 40), 255);
    assert_eq!((bytes[44 + 254], bytes[44 + 255]), (b'x', 0));
    assert_eq!(bytes.len(), SIZE);
}

#[test]
fn the_daemon_reads_what_the_kernel_wrote() {
    for kind in [Kind::Missing, Kind::Expire] {
        let mut bytes = Packet { kind, ..PACKET }.encode();
        let (token, tgid) = (7, 811);
        assert_eq!(Asked::decode(&bytes), Some(Asked { kind, token, tgid }));
        // Of an indirect autofs.
        bytes[4] = 3;
        assert_eq!(Asked::decode(&bytes), None);
        assert_eq!(Asked::decode(&[0; SIZE]), None);
    }
}
