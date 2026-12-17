//! A peer that acknowledges every byte but keeps its receive window closed
//! cannot keep unsent data alive past TCP_USER_TIMEOUT.

use cases::net::{get_int, poll_one, raw, set_int, POLLERR, SOL_SOCKET, SO_RCVBUF};
use std::{
    io::Write,
    net::{TcpListener, TcpStream},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

const TCP_USER_TIMEOUT: i32 = 18;
const SIOCOUTQNSD: i32 = 0x894b;

fn main() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    set_int(&listener, SOL_SOCKET, SO_RCVBUF, 4096).unwrap();
    let mut tx = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _rx = listener.accept().unwrap().0;
    set_int(&tx, 6, TCP_USER_TIMEOUT, 600).unwrap();
    let start = Instant::now();
    tx.write_all(&[42; 65536]).unwrap();
    let mut unsent = 0i32;
    // SAFETY: SIOCOUTQNSD writes one integer.
    assert_eq!(
        unsafe { raw::ioctl(tx.as_raw_fd(), SIOCOUTQNSD, &mut unsent) },
        0
    );
    assert!(unsent > 0 && unsent < 65536, "{unsent} bytes unsent");
    assert_ne!(poll_one(&tx, POLLERR, 4000).unwrap() & POLLERR, 0);
    assert!(start.elapsed() >= Duration::from_millis(500));
    assert_eq!(get_int(&tx, SOL_SOCKET, 4).unwrap(), 110);
}
