//! A queue has no operation to return an unread suffix to a TCP descriptor.
use epitaph::{CLOSE, DATA, Event, Op, Queue, RELEASE};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::time::Duration;

fn main() {
    let Ok(queue) = Queue::new(1 << 20) else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut socket, _) = listener.accept().unwrap();
    let handle = queue.attach(socket.as_raw_fd()).unwrap();
    peer.write_all(b"ab").unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    let mut events = [Event::default(); 32];
    // SAFETY: no ops.
    let n = unsafe { queue.turn(&[], &mut events, Some(Duration::from_secs(1))) }.unwrap();
    let data = events[..n].iter().find(|e| e.kind == DATA).unwrap();
    // SAFETY: the loan is live until RELEASE below.
    assert_eq!(unsafe { queue.lent(data) }, b"ab");
    let ops = [
        Op {
            code: RELEASE,
            from: handle,
            credit: 1,
            lent: queue.address(data),
            ..Op::default()
        },
        Op {
            code: CLOSE,
            handle,
            ..Op::default()
        },
    ];
    // SAFETY: no remaining reference to the loan.
    unsafe { queue.turn(&ops, &mut [], None) }.unwrap();
    let mut rest = Vec::new();
    socket.read_to_end(&mut rest).unwrap();
    println!("after reading one byte through the queue, recv returned {rest:?}");
    assert!(rest.is_empty());
    send_after_shutdown(&queue, &listener);
}

// A successful turn with no event slots need not mean a successful send.
fn send_after_shutdown(queue: &Queue, listener: &TcpListener) {
    let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (socket, _) = listener.accept().unwrap();
    let handle = queue.attach(socket.as_raw_fd()).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let send = Op {
        code: epitaph::SEND,
        handle,
        data: b"x".as_ptr() as u64,
        data_len: 1,
        ..Op::default()
    };
    // SAFETY: the byte is static, with no loans or releases.
    assert_eq!(unsafe { queue.turn(&[send], &mut [], None) }, Ok(0));
    let mut events = [Event::default(); 32];
    // SAFETY: no ops.
    let n = unsafe { queue.turn(&[], &mut events, Some(Duration::from_secs(1))) }.unwrap();
    let error = events[..n]
        .iter()
        .find(|e| e.handle == handle && e.kind == epitaph::ERROR)
        .unwrap();
    assert_eq!(
        std::io::Error::from_raw_os_error(error.value as i32).kind(),
        std::io::ErrorKind::BrokenPipe
    );
}
