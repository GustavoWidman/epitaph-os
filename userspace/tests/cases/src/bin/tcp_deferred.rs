//! A deferred accept waits for data or for the listener's timeout.
use cases::net::{get_int, poll_one, set_int};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
};

fn main() {
    const TCP_MAXSEG: i32 = 2;
    const TCP_DEFER_ACCEPT: i32 = 9;
    const TCP_USER_TIMEOUT: i32 = 18;
    const TCP_QUICKACK: i32 = 12;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    set_int(&listener, 6, TCP_DEFER_ACCEPT, 1).unwrap();
    set_int(&listener, 6, TCP_MAXSEG, 1200).unwrap();
    assert_eq!(get_int(&listener, 6, TCP_MAXSEG).unwrap(), 1200);
    let mut client = TcpStream::connect(addr).unwrap();
    assert_eq!(poll_one(&listener, 1, 10).unwrap(), 0);
    assert!((1000..=1200).contains(&get_int(&client, 6, TCP_MAXSEG).unwrap()));
    client.write_all(b"x").unwrap();
    assert_eq!(poll_one(&listener, 1, 2000).unwrap(), 1);
    let mut child = listener.accept().unwrap().0;
    set_int(&child, 6, TCP_USER_TIMEOUT, 4000).unwrap();
    assert_eq!(get_int(&child, 6, TCP_USER_TIMEOUT).unwrap(), 4000);
    set_int(&child, 6, TCP_QUICKACK, 0).unwrap();
    let mut buf = [0];
    child.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"x");
    set_int(&child, 6, TCP_QUICKACK, 1).unwrap();
    let _silent = TcpStream::connect(addr).unwrap();
    assert_eq!(poll_one(&listener, 1, 10).unwrap(), 0);
    assert_eq!(poll_one(&listener, 1, 3000).unwrap(), 1);
    listener.accept().unwrap();
}
