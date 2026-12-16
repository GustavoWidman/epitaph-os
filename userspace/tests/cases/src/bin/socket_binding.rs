//! A bind may choose an address but leave port allocation to connect.
use cases::net::{
    bind, connect, get_int, get_opt, if_index, local_addr, poll_one, recv, set_int, set_opt,
    socket, AF_INET, POLLIN, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET,
};
use std::{io::Write, net::TcpListener};
fn main() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    for kind in [SOCK_DGRAM, SOCK_STREAM] {
        let fd = socket(AF_INET, kind).unwrap();
        let index = if_index("lo");
        set_int(&fd, SOL_SOCKET, 62, index).unwrap();
        assert_eq!(get_int(&fd, SOL_SOCKET, 62).unwrap(), index);
        set_int(&fd, 0, 24, 1).unwrap();
        bind(&fd, "127.0.0.1:0".parse().unwrap()).unwrap();
        assert_eq!(local_addr(&fd).unwrap().port(), 0);
        connect(&fd, address).unwrap();
        assert_ne!(local_addr(&fd).unwrap().port(), 0);
        assert_eq!(
            get_opt::<[i32; 3]>(&fd, SOL_SOCKET, 17).unwrap(),
            [0, -1, -1]
        );
        set_opt(&fd, SOL_SOCKET, 66, &[1i64, 0]).unwrap();
        assert_eq!(get_opt::<[i64; 2]>(&fd, SOL_SOCKET, 20).unwrap(), [1, 0]);
        if kind == SOCK_STREAM {
            let mut peer = listener.accept().unwrap().0;
            set_int(&fd, SOL_SOCKET, 18, 4).unwrap();
            set_int(&fd, 6, 25, 1024).unwrap();
            assert_eq!(get_int(&fd, 6, 25).unwrap(), 1024);
            peer.write_all(b"abc").unwrap();
            assert_eq!(poll_one(&fd, POLLIN, 10).unwrap(), 0);
            peer.write_all(b"d").unwrap();
            assert_eq!(poll_one(&fd, POLLIN, 2000).unwrap(), POLLIN);
            assert_eq!(recv(&fd, &mut [0; 8], 0).unwrap(), 4);
        }
    }
}
