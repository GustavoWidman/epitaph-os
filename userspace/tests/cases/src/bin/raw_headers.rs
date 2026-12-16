//! Send whole IP packets over a raw socket and read them on loopback.
use cases::net::{
    connect, get_int, poll_one, recv, send, set_int, socket_of, AF_INET, AF_INET6, POLLIN, SOCK_RAW,
};
fn main() {
    for (family, level, option, local) in [
        (AF_INET, 0, 3, "127.0.0.1:0"),
        (AF_INET6, 41, 36, "[::1]:0"),
    ] {
        let rx = socket_of(family, SOCK_RAW, 253).unwrap();
        let tx = socket_of(family, SOCK_RAW, 253).unwrap();
        connect(&tx, local.parse().unwrap()).unwrap();
        assert_eq!(get_int(&tx, level, option).unwrap(), 0);
        set_int(&tx, level, option, 1).unwrap();
        assert_eq!(get_int(&tx, level, option).unwrap(), 1);
        let mut packet = if family == AF_INET {
            vec![
                0x45, 0, 0, 0, 0, 0, 0, 0, 64, 253, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1,
            ]
        } else {
            let mut data = vec![0; 40];
            data[..8].copy_from_slice(&[0x60, 0, 0, 0, 0, 4, 253, 64]);
            data[23] = 1;
            data[39] = 1;
            data
        };
        packet.extend(b"data");
        assert_eq!(send(&tx, &packet, 0).unwrap(), packet.len());
        assert_eq!(poll_one(&rx, POLLIN, 2000).unwrap(), POLLIN);
        let mut buf = [0; 80];
        let n = recv(&rx, &mut buf, 0).unwrap();
        assert_eq!(n, if family == AF_INET { 24 } else { 4 });
        assert_eq!(&buf[n - 4..n], b"data");
        let raw = socket_of(family, SOCK_RAW, 255).unwrap();
        assert_eq!(get_int(&raw, level, option).unwrap(), 1);
    }
}
