//! What `TCP_INFO` and `/proc/net/snmp` count of segments that go again: as
//! many as the peer sees, which is played through a TUN device and loses some.

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::net::{
    bind, connect, get_opt, must_fail, poll_one, send, shutdown, socket, TcpInfo, AF_INET,
    EINPROGRESS, IPPROTO_TCP, POLLIN, POLLOUT, SOCK_NONBLOCK, SOCK_STREAM, TCP_INFO,
};
use cases::networks::Machine;
use cases::tunnel::{
    parse_ipv4_tcp, tcp_packet, ParsedTcp, Tunnel, IFF_NO_PI, IFF_TUN, TCP_ACK, TCP_FIN, TCP_SYN,
};

const LOCAL: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 78, 0, 2);
const PORT: u16 = 7;
const SHUT_WR: i32 = 1;
const MSS: usize = 1000;
/// What fits into the first window.
const COUNT: usize = 10;
const ISS: u32 = 1000;

/// The other end of a connection.
struct Peer<'a> {
    tun: &'a Tunnel,
    port: u16,
    has_sack: bool,
    /// Where what was not sent before starts.
    sent: Option<u32>,
    /// All before this arrived.
    next: u32,
    /// Where what arrived past it starts and ends.
    past: BTreeMap<u32, u32>,
    /// The segments that came again and their data.
    again: u32,
    bytes_again: u64,
    /// `RetransSegs` before the connection.
    before: u64,
}

fn retransmitted() -> u64 {
    let text = must(fs::read_to_string("/proc/net/snmp"), "/proc/net/snmp");
    let mut lines = text.lines().filter(|line| line.starts_with("Tcp:"));
    let names = lines.next().unwrap_or_default().split_whitespace();
    let values = lines.next().unwrap_or_default().split_whitespace();
    let mut fields = names.zip(values);
    let found = fields.find(|(name, _)| *name == "RetransSegs");
    must(found.unwrap_or_default().1.parse(), "RetransSegs")
}

impl Peer<'_> {
    /// The peer of a new connection from `port`, and that connection.
    fn new(tun: &Tunnel, port: u16, has_sack: bool) -> (Peer<'_>, OwnedFd) {
        let peer = Peer {
            tun,
            port,
            has_sack,
            sent: None,
            next: 0,
            past: BTreeMap::new(),
            again: 0,
            bytes_again: 0,
            before: retransmitted(),
        };
        let client = must(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK), "socket");
        must(bind(&client, SocketAddr::from((LOCAL, port))), "bind");
        let to = SocketAddr::from((PEER, PORT));
        must_fail(connect(&client, to), EINPROGRESS, "connect");
        (peer, client)
    }

    /// The next segment that takes sequence numbers.
    fn segment(&mut self) -> ParsedTcp {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            let left = until.saturating_duration_since(Instant::now());
            let ready = must(
                poll_one(&self.tun.file, POLLIN, left.as_millis() as i32),
                "poll",
            );
            if ready & POLLIN == 0 {
                fail(format!("port {}: nothing came for 10 s", self.port));
            }
            if let Some(segment) = self.read() {
                return segment;
            }
        }
    }

    /// Reads a packet and counts it if it is a segment that came before.
    fn read(&mut self) -> Option<ParsedTcp> {
        let packet = must(self.tun.read(), "read tun0");
        let segment = parse_ipv4_tcp(&packet).filter(|segment| segment.src_port == self.port)?;
        let end = end(&segment);
        if end == segment.seq {
            return None;
        }
        match self.sent {
            Some(sent) if end.wrapping_sub(sent) as i32 <= 0 => {
                self.again += 1;
                self.bytes_again += segment.length as u64;
            }
            _ => self.sent = Some(end),
        }
        Some(segment)
    }

    /// Answers the SYN, and gives where the data starts.
    fn accept(&mut self) -> u32 {
        let syn = self.segment();
        expect(syn.flags & TCP_SYN, TCP_SYN, "a SYN");
        self.next = end(&syn);
        let [high, low] = (MSS as u16).to_be_bytes();
        let options = [2, 4, high, low, 4, 2, 1, 1];
        let length = if self.has_sack { 8 } else { 4 };
        self.send(ISS, TCP_SYN | TCP_ACK, &options[..length]);
        self.next
    }

    fn send(&self, seq: u32, flags: u8, options: &[u8]) {
        let (from, to) = ((PEER, PORT), (LOCAL, self.port));
        let packet = tcp_packet(from, to, seq, self.next, flags, options, &[]);
        must(self.tun.write(&packet), "write tun0");
    }

    /// Takes in what arrived.
    fn keep(&mut self, segment: &ParsedTcp) {
        self.past.insert(segment.seq, end(segment));
        while let Some(end) = self.past.remove(&self.next) {
            self.next = end;
        }
    }

    /// Acknowledges what arrived, with the first stretch past a gap.
    fn acknowledge(&self) {
        let mut options = vec![];
        let first = self.past.first_key_value().filter(|_| self.has_sack);
        if let Some((start, mut to)) = first.map(|(start, end)| (*start, *end)) {
            while let Some(end) = self.past.get(&to) {
                to = *end;
            }
            options.extend([1, 1, 5, 10]);
            options.extend(start.to_be_bytes());
            options.extend(to.to_be_bytes());
        }
        self.send(ISS + 1, TCP_ACK, &options);
    }

    /// Compares what `client` counts with what came, `out` segments of which
    /// are still to be acknowledged.
    fn compare(&mut self, client: &OwnedFd, out: u32, what: &str) -> TcpInfo {
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            while must(poll_one(&self.tun.file, POLLIN, 0), "poll") & POLLIN != 0 {
                self.read();
            }
            let info: TcpInfo = must(get_opt(client, IPPROTO_TCP, TCP_INFO), "TCP_INFO");
            let machine = retransmitted() - self.before;
            let counts = (
                info.total_retrans,
                info.bytes_retrans,
                machine,
                info.retrans,
            );
            let came = (self.again, self.bytes_again, u64::from(self.again), out);
            if counts == came {
                println!("{what}: {} segments again", self.again);
                return info;
            }
            // A timer may have sent one more in between.
            if Instant::now() > until {
                fail(format!(
                    "{what}: tcpi_total_retrans, tcpi_bytes_retrans, RetransSegs and \
                     tcpi_retrans are {counts:?}, but {came:?} came"
                ));
            }
            sleep(Duration::from_millis(1));
        }
    }
}

/// Where the sequence numbers of `segment` end.
fn end(segment: &ParsedTcp) -> u32 {
    let flags = u32::from(segment.flags & TCP_SYN != 0) + u32::from(segment.flags & TCP_FIN != 0);
    segment.seq.wrapping_add(segment.length as u32 + flags)
}

/// A SYN that goes again is a segment without data.
fn lost_syn(tun: &Tunnel) {
    let (mut peer, client) = Peer::new(tun, 1001, true);
    for _ in 0..2 {
        peer.segment();
    }
    peer.compare(&client, 1, "a lost SYN");
}

/// Sends a window of which only `arrives` arrives at first, and then all that
/// goes again.
fn lost_data(tun: &Tunnel, port: u16, has_sack: bool, arrives: &[usize], what: &str) {
    let (mut peer, client) = Peer::new(tun, port, has_sack);
    let start = peer.accept();
    must(poll_one(&client, POLLOUT, 5000), "poll the client");
    let data = vec![7; COUNT * MSS];
    expect(must(send(&client, &data, 0), "send"), data.len(), "sent");
    let all = start.wrapping_add(data.len() as u32);
    while peer.sent != Some(all) {
        let segment = peer.segment();
        let index = segment.seq.wrapping_sub(start) as usize / MSS;
        if arrives.contains(&index) {
            peer.keep(&segment);
        }
    }
    if arrives.is_empty() {
        // Nothing but the timer tells of the loss.
        peer.segment();
        let info = peer.compare(&client, 1, "a timeout");
        expect(info.ca_state, 4, "tcpi_ca_state after a timeout");
        peer.next = start.wrapping_add(MSS as u32);
    }
    peer.acknowledge();
    while peer.next != all {
        let segment = peer.segment();
        peer.keep(&segment);
        peer.acknowledge();
    }
    peer.compare(&client, 0, what);
    if peer.again < (COUNT - arrives.len()) as u32 {
        fail(format!("{what}: only {} segments again", peer.again));
    }

    if !has_sack {
        must(shutdown(&client, SHUT_WR), "shutdown");
        for _ in 0..2 {
            expect(peer.segment().flags & TCP_FIN, TCP_FIN, "a FIN");
        }
        peer.compare(&client, 1, "a lost FIN");
    }
}

/// Runs `case` on a machine of its own. The FIN of a connection that is closed
/// goes again too, as its peer is gone, and counts for its machine.
fn on_new_machine(case: impl FnOnce(&Tunnel)) {
    let machine = Machine::new();
    let tun = machine.on(|| Tunnel::nonblocking("tun0", IFF_TUN | IFF_NO_PI));
    machine.address("tun0", "10.78.0.1/24");
    machine.raise("tun0");
    machine.on(|| case(&tun));
}

fn main() {
    on_new_machine(lost_syn);
    on_new_machine(|tun| lost_data(tun, 1002, true, &[3, 4], "eight lost segments"));
    on_new_machine(|tun| lost_data(tun, 1003, false, &[], "a lost window"));
}
