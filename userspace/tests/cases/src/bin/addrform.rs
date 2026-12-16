//! IPv6 retains the IPv6 socket API on a mapped IPv4 connection.
use cases::net::{get_int, set_int, SOL_SOCKET};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;

fn mapped(fd: &impl AsRawFd) {
    const IPV6_ADDRFORM: i32 = 1;
    assert_eq!(
        set_int(fd, 41, IPV6_ADDRFORM, 2)
            .unwrap_err()
            .raw_os_error(),
        Some(92)
    );
    assert_eq!(
        get_int(fd, 41, IPV6_ADDRFORM).unwrap_err().raw_os_error(),
        Some(92)
    );
    assert_eq!(get_int(fd, SOL_SOCKET, 39).unwrap(), 10);
}
fn main() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let address = format!("[::ffff:127.0.0.1]:{port}");
    let tcp = TcpStream::connect(&address).unwrap();
    let _peer = listener.accept().unwrap();
    mapped(&tcp);
    let udp = UdpSocket::bind("[::]:0").unwrap();
    udp.connect(&address).unwrap();
    mapped(&udp);
}
