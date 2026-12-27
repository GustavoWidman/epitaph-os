//! What is known of connections with the other machine as one does not go on.

use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

use cases::identity::must;
use cases::net::{get_opt, TcpInfo, IPPROTO_TCP, TCP_INFO};

/// What the kernel says of all connections.
pub const FILES: [&str; 2] = ["/proc/net/tcp", "/proc/net/tcp6"];

/// Where the other machine hears that it has to say what it knows of its own
/// ends, as `crates/xtask/src/test/far_end.rs` has it.
const FAR: Ipv4Addr = Ipv4Addr::new(10, 7, 0, 2);
const TOLD: u16 = 12;

/// What this end of `streams` is like, of which the kernel says `rows`. The
/// other machine says it of its own ends as the test fails.
pub fn state(streams: &[(&str, TcpStream)], rows: &[String]) -> String {
    let told = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0));
    let told = told.and_then(|socket| socket.send_to(b"look", (FAR, TOLD)));
    let mut all = format!("\nthe other machine is asked: {told:?}");
    for (name, stream) in streams {
        let port = |end: std::io::Result<SocketAddr>| must(end, "the address of an end").port();
        let ports = [port(stream.local_addr()), port(stream.peer_addr())];
        let ends = ports.map(|port| format!(":{port:04X}"));
        let is_its = |row: &&str| {
            let mut fields = row.split_whitespace().skip(1);
            ends.iter()
                .all(|end| fields.next().is_some_and(|field| field.ends_with(end)))
        };
        let row = rows.iter().flat_map(|rows| rows.lines()).find(is_its);
        let info: std::io::Result<TcpInfo> = get_opt(stream, IPPROTO_TCP, TCP_INFO);
        all += &format!("\n{name}, {ports:?}: {row:?} {info:?}");
    }
    // The other machine answers nothing, and has to hear it before a reset.
    thread::sleep(Duration::from_millis(200));
    all
}
