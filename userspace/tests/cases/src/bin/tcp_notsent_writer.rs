//! A writer that waits because too much is unsent goes on for as long as the
//! reader takes something, also when an acknowledgment woke it too early.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use cases::namespaces::must;
use cases::net::{set_int, IPPROTO_TCP, SOL_SOCKET, SO_RCVBUF};
use cases::networks::Machine;
use cases::{emulated, fail};

const TCP_NOTSENT_LOWAT: i32 = 25;
const LENGTH: usize = 2 << 20;

fn main() {
    // Two machines, as sockets of one may hand data over without segments.
    let (near, far) = (Machine::new(), Machine::new());
    near.join("wire", &far, "wire");
    near.address("wire", "10.9.0.1/24");
    far.address("wire", "10.9.0.2/24");
    let listener = must(far.on(|| TcpListener::bind("10.9.0.2:0")), "a listener");
    must(
        set_int(&listener, SOL_SOCKET, SO_RCVBUF, 32 << 10),
        "a small window",
    );
    let to = must(listener.local_addr(), "an address");
    let mut sender = must(near.on(|| TcpStream::connect(to)), "a connection");
    let (mut receiver, _) = must(listener.accept(), "a connection");
    must(
        set_int(&sender, IPPROTO_TCP, TCP_NOTSENT_LOWAT, 4096),
        "a limit",
    );
    let (tell, done) = mpsc::channel();
    thread::spawn(move || {
        must(sender.write_all(&vec![0x5a; LENGTH]), "a stream");
        let _ = tell.send(());
    });
    thread::spawn(move || {
        let mut data = vec![0; 16 << 10];
        while must(receiver.read(&mut data), "a stream") > 0 {
            thread::sleep(Duration::from_micros(200));
        }
    });
    let most = Duration::from_secs(if emulated() { 30 } else { 8 });
    if done.recv_timeout(most).is_err() {
        fail("the writer still waits");
    }
}
