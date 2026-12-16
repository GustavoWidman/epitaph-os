//! Per-packet marks, priorities and destination addresses on UDP.
use cases::{
    net::{get_int, set_int, SOL_SOCKET},
    networks::told,
};
use std::net::UdpSocket;
fn main() {
    for (local, level, option) in [("127.0.0.1:0", 0, 20), ("[::1]:0", 41, 74)] {
        let tx = UdpSocket::bind(local).unwrap();
        let rx = UdpSocket::bind(local).unwrap();
        let address = rx.local_addr().unwrap();
        let send = || tx.send_to(b"one", address).unwrap();
        for (set, get, value) in [(12, 82, 5i32), (36, 75, 42)] {
            set_int(&tx, SOL_SOCKET, set, value).unwrap();
            assert_eq!(get_int(&tx, SOL_SOCKET, set).unwrap(), value);
            set_int(&rx, SOL_SOCKET, get, 1).unwrap();
            send();
            let (_, data, _) = told(&rx, &mut [0; 3], SOL_SOCKET, set);
            assert_eq!(data, value.to_ne_bytes());
            set_int(&rx, SOL_SOCKET, get, 0).unwrap();
        }
        set_int(&rx, level, option, 1).unwrap();
        send();
        let (_, data, _) = told(&rx, &mut [0; 3], level, option);
        assert_eq!(data[2..4], address.port().to_be_bytes());
        assert_eq!(data.len(), if level == 0 { 16 } else { 28 });
    }
}
