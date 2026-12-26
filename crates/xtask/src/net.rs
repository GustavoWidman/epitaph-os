//! The host side of a machine's network card: QEMU's user network, an HTTP
//! server for the files a guest fetches and a DNS server for the one name
//! it resolves.
//!
//! QEMU's user network leases the guest 10.0.2.15/24 over DHCP and puts the
//! host's loopback at 10.0.2.2, so the guest reaches a server on an
//! ephemeral port of 127.0.0.1 at 10.0.2.2 and that port. QEMU's own DNS at
//! 10.0.2.3 asks the host's resolver, which no test controls; QEMU forwards
//! the guest's TCP connections to 10.0.2.100:53 to the DNS server here
//! instead, which answers over TCP, as a resolver told `options use-vc`
//! asks.

use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::disk::splitmix64;

/// The card's MAC address, which the guest's tests expect.
pub(crate) const MAC: &str = "52:54:00:12:34:56";
/// The address of the card on the tap, by which a test finds it.
const TAP_MAC: &str = "52:54:00:12:34:57";
/// The host as the guest sees it.
pub(crate) const HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// Where the guest reaches the DNS server, and the one name it knows,
/// which it resolves to [`HOST`].
pub(crate) const DNS_SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 100);
pub(crate) const DNS_NAME: &str = "files.epitaph.test";
/// The guest port that a forwarded host port reaches.
pub(crate) const GUEST_PORT: u16 = 8000;

/// The files the HTTP server serves: 16 MiB of [`big`] and a line of text.
pub(crate) const BIG_PATH: &str = "/big";
pub(crate) const SMALL_PATH: &str = "/small";
pub(crate) const SMALL: &[u8] = b"served to files.epitaph.test\n";

const BIG_BYTES: usize = 16 << 20;
/// The words of the big file: the `index`th little-endian `u64` is
/// `splitmix64(BIG_SEED + index)`.
const BIG_SEED: u64 = 0x6e65_7464_6576_0000;
/// How long a server waits for a client that went quiet.
const IDLE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
pub(crate) enum Model {
    #[default]
    Virtio,
    E1000e,
    Igb,
    UsbNet,
}

impl Model {
    pub(crate) const ALL: [Self; 4] = [Self::Virtio, Self::E1000e, Self::Igb, Self::UsbNet];
}

/// The other end of the cable of a card, which is not on QEMU's user network
/// then.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Cable {
    /// A port of 127.0.0.1 that somebody has.
    Port(u16),
    /// The machine that waits at the Unix socket with this path.
    To(PathBuf),
    /// Another machine, for which this one waits there.
    At(PathBuf),
}

/// A network card on QEMU's user network, with host ports forwarded
/// into the guest and guest connections forwarded out.
#[derive(Default)]
pub(crate) struct Card {
    pub(crate) model: Model,
    /// Its place among the cards of the machine, each on a network of its
    /// own.
    pub(crate) index: u8,
    /// A host port on 127.0.0.1 and the guest port that QEMU forwards it to.
    pub(crate) hostfwd: Option<(u16, u16)>,
    /// The host port on 127.0.0.1 of the DNS server that the guest reaches
    /// at [`DNS_SERVER`] port 53.
    pub(crate) dns: Option<u16>,
    /// The functions of its PCI device after its own are the cards of
    /// [`with_few_vectors`].
    pub(crate) has_others: bool,
    /// The guest gets its address and reaches nothing: not the host, and not
    /// the world.
    pub(crate) isolated: bool,
    pub(crate) cable: Option<Cable>,
}

impl Card {
    /// Its MAC address: [`MAC`] for the first, and the ones after that.
    pub(crate) fn mac(&self) -> String {
        let (rest, last) = MAC.rsplit_once(':').expect("a MAC address");
        let last = u8::from_str_radix(last, 16).expect("a MAC address");
        format!("{rest}:{:02x}", last + self.index)
    }

    /// QEMU's arguments for the card, a PCI device placed after any disk,
    /// with the MAC address the tests expect. With `mq=on` it offers
    /// multiqueue, though with one queue pair: the user network has no
    /// more, and no checksum or segmentation offloads either.
    pub(crate) fn args(&self) -> Vec<String> {
        let index = self.index;
        let mut netdev = format!("user,id=net{index}");
        if self.isolated {
            netdev.push_str(",restrict=on");
        }
        if let Some((host, guest)) = self.hostfwd {
            let _ = write!(netdev, ",hostfwd=tcp:127.0.0.1:{host}-:{guest}");
        }
        if let Some(port) = self.dns {
            let _ = write!(netdev, ",guestfwd=tcp:{DNS_SERVER}:53-tcp:127.0.0.1:{port}");
        }
        if let Some(cable) = &self.cable {
            let unix = |path: &Path| format!("addr.type=unix,addr.path={}", path.display());
            let (waits, end) = match cable {
                Cable::Port(port) => (
                    "off",
                    format!("addr.type=inet,addr.host=127.0.0.1,addr.port={port}"),
                ),
                Cable::To(path) => ("off", unix(path)),
                Cable::At(path) => ("on", unix(path)),
            };
            netdev = format!("stream,id=net{index},server={waits},{end}");
        }
        let device = match self.model {
            Model::Virtio => "virtio-net-pci,mq=on",
            Model::E1000e => "e1000e",
            Model::Igb => "igb",
            Model::UsbNet => "usb-net,bus=netusb.0,port=1",
        };
        let mut args = Vec::new();
        if matches!(self.model, Model::UsbNet) {
            args.extend(["-device".to_string(), "qemu-xhci,id=netusb".to_string()]);
        }
        let place = if self.has_others { ",function=0" } else { "" };
        args.extend([
            "-netdev".into(),
            netdev,
            "-device".into(),
            format!(
                "{device},id=nic{index},netdev=net{index},mac={}{place}",
                self.mac()
            ),
        ]);
        if self.has_others {
            args.extend(with_few_vectors());
        }
        args
    }
}

/// QEMU's arguments for virtio cards that have fewer vectors than a pair of
/// queues and the configuration take. The first two have none, as the one of
/// `-nic user,model=virtio-net-pci`, and share an interrupt pin. Card `n` is
/// on a network of its own, 10.0.`10 + n`.0/24, and reaches only its gateway
/// there.
fn with_few_vectors() -> Vec<String> {
    let card = |(index, vectors): (u8, u8)| {
        let card = Card {
            index,
            ..Card::default()
        };
        [
            "-netdev".into(),
            format!(
                "user,id=net{index},net=10.0.{}.0/24,restrict=on",
                10 + index
            ),
            "-device".into(),
            format!(
                "virtio-net-pci,id=nic{index},netdev=net{index},mac={},vectors={vectors},\
                 function={index}",
                card.mac()
            ),
        ]
    };
    (1..).zip([0, 0, 1, 2]).flat_map(card).collect()
}

/// QEMU's arguments for a second card, if `EPITAPH_TAP` names a tap device of
/// the host for it: what goes over a wire and not through QEMU, which the user
/// network does. `vhost` has the host's kernel move the packets.
pub(crate) fn tap_args() -> Vec<String> {
    let Ok(tap) = std::env::var("EPITAPH_TAP") else {
        return Vec::new();
    };
    vec![
        "-netdev".into(),
        format!("tap,id=tap,ifname={tap},script=no,downscript=no,vhost=on"),
        "-device".into(),
        format!("virtio-net-pci,netdev=tap,mac={TAP_MAC}"),
    ]
}

/// The big file, made once.
pub(crate) fn big() -> &'static [u8] {
    static BIG: OnceLock<Vec<u8>> = OnceLock::new();
    BIG.get_or_init(|| {
        (0..(BIG_BYTES / 8) as u64)
            .flat_map(|index| splitmix64(BIG_SEED + index).to_le_bytes())
            .collect()
    })
}

/// The MD5 of `data` in hex, as `md5sum` has it.
pub(crate) fn md5(data: &[u8]) -> Result<String, String> {
    let fail = |err: io::Error| format!("failed to run md5sum: {err}");
    let mut child = Command::new("md5sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(fail)?;
    let written = child.stdin.take().expect("stdin is piped").write_all(data);
    let output = child.wait_with_output().map_err(fail)?;
    written.map_err(fail)?;
    let hash = String::from_utf8_lossy(&output.stdout);
    match hash.split_whitespace().next() {
        Some(hash) if output.status.success() => Ok(hash.to_string()),
        _ => Err(format!("md5sum failed with {}", output.status)),
    }
}

/// A port of 127.0.0.1 that nothing listened on a moment ago, for QEMU to
/// listen on.
pub(crate) fn free_port() -> Result<u16, String> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| listener.local_addr())
        .map(|addr| addr.port())
        .map_err(|err| format!("failed to find a free port: {err}"))
}

/// A TCP server on an ephemeral port of 127.0.0.1 that serves each
/// connection on a thread of its own until it is dropped.
pub(crate) struct Server {
    port: u16,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
}

impl Server {
    pub(crate) fn start(serve: fn(TcpStream) -> io::Result<()>) -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|err| format!("failed to listen on 127.0.0.1: {err}"))?;
        let port = listener
            .local_addr()
            .map_err(|err| format!("failed to read the server's address: {err}"))?
            .port();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let accept = thread::spawn(move || {
            for stream in listener.incoming() {
                if stopped.load(Ordering::Acquire) {
                    break;
                }
                if let Ok(stream) = stream {
                    thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(IDLE));
                        let _ = serve(stream);
                    });
                }
            }
        });
        Ok(Self {
            port,
            stop,
            accept: Some(accept),
        })
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Wakes the accept loop, which then sees the flag.
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
    }
}

/// Answers HTTP GETs of [`BIG_PATH`] and [`SMALL_PATH`] with a
/// `Content-Length`, keeping an HTTP/1.1 connection open between requests
/// unless the client says `Connection: close`. A PUT of the same size as
/// the big file exercises the guest's transmit ring.
pub(crate) fn serve_http(stream: TcpStream) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    loop {
        let mut request = String::new();
        if reader.read_line(&mut request)? == 0 {
            return Ok(());
        }
        let words: Vec<&str> = request.split_whitespace().collect();
        let mut length = None;
        let mut close = words.get(2) != Some(&"HTTP/1.1");
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header)? == 0 {
                return Ok(());
            }
            let header = header.trim_end();
            if header.is_empty() {
                break;
            }
            if let Some((name, value)) = header.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse::<usize>().ok();
                } else if name.eq_ignore_ascii_case("connection") {
                    close = !value.trim().eq_ignore_ascii_case("keep-alive");
                }
            }
        }
        let (status, body): (&str, &[u8]) = match words[..] {
            ["PUT", BIG_PATH, _] if length == Some(BIG_BYTES) => {
                let mut upload = reader.by_ref().take(BIG_BYTES as u64);
                if io::copy(&mut upload, &mut io::sink())? != BIG_BYTES as u64 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                ("200 OK", b"")
            }
            ["GET", BIG_PATH, _] => ("200 OK", big()),
            ["GET", SMALL_PATH, _] => ("200 OK", SMALL),
            ["GET", _, _] => ("404 Not Found", b"not found\n"),
            _ => {
                close = true;
                ("400 Bad Request", b"bad request\n")
            }
        };
        write!(
            writer,
            "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{}\r\n",
            body.len(),
            if close { "Connection: close\r\n" } else { "" }
        )?;
        writer.write_all(body)?;
        writer.flush()?;
        if close {
            return Ok(());
        }
    }
}

/// Answers DNS queries over TCP, each message after its length in two
/// bytes, until the client closes or sends what is not a query.
pub(crate) fn serve_dns(mut stream: TcpStream) -> io::Result<()> {
    loop {
        let mut len = [0; 2];
        match stream.read_exact(&mut len) {
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            read => read?,
        }
        let mut query = vec![0; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut query)?;
        let Some(reply) = dns_reply(&query) else {
            return Ok(());
        };
        let mut message = (reply.len() as u16).to_be_bytes().to_vec();
        message.extend_from_slice(&reply);
        stream.write_all(&message)?;
    }
}

const DNS_HEADER: usize = 12;
const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;
const RCODE_FORMERR: u16 = 1;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_NOTIMP: u16 = 4;

/// The reply to the DNS message `query`: for [`DNS_NAME`], its A record
/// [`HOST`] and no record of any other type; for any other name, NXDOMAIN;
/// for a query of other than one question, an error. `None` when `query`
/// is too short to answer or is itself a reply.
pub(crate) fn dns_reply(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < DNS_HEADER {
        return None;
    }
    let field = |at: usize| u16::from_be_bytes([query[at], query[at + 1]]);
    let flags = field(2);
    if flags & 0x8000 != 0 {
        return None;
    }
    let opcode = flags & 0x7800;
    let recursion_desired = flags & 0x0100;
    let reply = |rcode: u16, question: &[u8], answers: u16| {
        let mut reply = query[..2].to_vec();
        // A reply, authoritative, with the query's opcode and RD bit.
        let flags = 0x8000 | opcode | 0x0400 | recursion_desired | rcode;
        let questions = u16::from(!question.is_empty());
        for value in [flags, questions, answers, 0, 0] {
            reply.extend_from_slice(&value.to_be_bytes());
        }
        reply.extend_from_slice(question);
        reply
    };
    if opcode != 0 {
        return Some(reply(RCODE_NOTIMP, &[], 0));
    }
    let Some((name, end)) = (field(4) == 1)
        .then(|| question_name(query))
        .flatten()
        .filter(|&(_, end)| end + 4 <= query.len())
    else {
        return Some(reply(RCODE_FORMERR, &[], 0));
    };
    let question = &query[DNS_HEADER..end + 4];
    let (qtype, qclass) = (field(end), field(end + 2));
    if !name.eq_ignore_ascii_case(DNS_NAME) {
        return Some(reply(RCODE_NXDOMAIN, question, 0));
    }
    if qtype != TYPE_A || qclass != CLASS_IN {
        return Some(reply(0, question, 0));
    }
    let mut message = reply(0, question, 1);
    // The question's name by a pointer to it, the type, the class, a TTL of
    // a minute and the address.
    message.extend_from_slice(&[0xc0, DNS_HEADER as u8]);
    for value in [TYPE_A, CLASS_IN, 0, 60, 4] {
        message.extend_from_slice(&value.to_be_bytes());
    }
    message.extend_from_slice(&HOST.octets());
    Some(message)
}

/// The dotted name of the question after the header of `query`, and where
/// it ends. Labels only: a query's one name has no earlier name to point
/// to.
fn question_name(query: &[u8]) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut at = DNS_HEADER;
    loop {
        let len = usize::from(*query.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        labels.push(std::str::from_utf8(query.get(at..at + len)?).ok()?);
        at += len;
    }
    Some((labels.join("."), at))
}

/// One HTTP/1.0 GET of `path` from port `port` of 127.0.0.1 on a
/// connection of its own: the status and the body.
pub(crate) fn get(port: u16, path: &str) -> Result<(u16, Vec<u8>), String> {
    let fail = |err: io::Error| format!("GET {path} from port {port}: {err}");
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).map_err(fail)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(fail)?;
    write!(stream, "GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").map_err(fail)?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).map_err(fail)?;
    let head_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| format!("GET {path} from port {port}: no end of headers"))?;
    let head = String::from_utf8_lossy(&response[..head_end]);
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("GET {path} from port {port}: no status in {head:?}"))?;
    Ok((status, response[head_end + 4..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query of id 0x1234 with recursion desired, for `name` and `qtype`.
    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&qtype.to_be_bytes());
        query.extend_from_slice(&CLASS_IN.to_be_bytes());
        query
    }

    /// The reply's flags, then its question, answer, authority and
    /// additional counts.
    fn header(reply: &[u8]) -> [u16; 5] {
        std::array::from_fn(|i| u16::from_be_bytes([reply[2 + 2 * i], reply[3 + 2 * i]]))
    }

    #[test]
    fn the_dns_server_knows_one_name_and_its_one_address() {
        let asked = query("Files.Epitaph.Test", TYPE_A);
        let reply = dns_reply(&asked).unwrap();
        assert_eq!(reply[..2], [0x12, 0x34]);
        assert_eq!(header(&reply), [0x8500, 1, 1, 0, 0]);
        assert_eq!(reply[12..asked.len()], asked[12..]);
        let answer = &reply[asked.len()..];
        assert_eq!(answer[..2], [0xc0, 12]);
        assert_eq!(answer[2..10], [0, 1, 0, 1, 0, 0, 0, 60]);
        assert_eq!(answer[10..], [0, 4, 10, 0, 2, 2]);

        const TYPE_AAAA: u16 = 28;
        let reply = dns_reply(&query(DNS_NAME, TYPE_AAAA)).unwrap();
        assert_eq!(header(&reply), [0x8500, 1, 0, 0, 0]);
        let reply = dns_reply(&query("example.com", TYPE_A)).unwrap();
        assert_eq!(header(&reply), [0x8503, 1, 0, 0, 0]);
    }

    #[test]
    fn the_dns_server_refuses_what_is_not_one_plain_question() {
        let mut two = query(DNS_NAME, TYPE_A);
        two[5] = 2;
        assert_eq!(header(&dns_reply(&two).unwrap()), [0x8501, 0, 0, 0, 0]);
        let mut status = query(DNS_NAME, TYPE_A);
        status[2] |= 2 << 3;
        assert_eq!(header(&dns_reply(&status).unwrap()), [0x9504, 0, 0, 0, 0]);
        let full = query(DNS_NAME, TYPE_A);
        for len in 12..full.len() {
            assert_eq!(
                header(&dns_reply(&full[..len]).unwrap())[0],
                0x8501,
                "{len}"
            );
        }
        let mut pointer = full.clone();
        pointer[12] = 0xc0;
        assert_eq!(header(&dns_reply(&pointer).unwrap())[0], 0x8501);
        assert!(dns_reply(&full[..11]).is_none());
        let mut reply = full;
        reply[2] |= 0x80;
        assert!(dns_reply(&reply).is_none());
    }

    #[test]
    fn the_http_server_serves_its_files_and_keeps_a_connection_open() {
        let server = Server::start(serve_http).unwrap();
        assert_eq!(
            get(server.port(), SMALL_PATH).unwrap(),
            (200, SMALL.to_vec())
        );
        assert_eq!(get(server.port(), "/nothing").unwrap().0, 404);

        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, server.port())).unwrap();
        let request = format!("GET {SMALL_PATH} HTTP/1.1\r\nHost: x\r\n\r\n");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n{}",
            SMALL.len(),
            String::from_utf8_lossy(SMALL)
        );
        for _ in 0..2 {
            stream.write_all(request.as_bytes()).unwrap();
            let mut got = vec![0; response.len()];
            stream.read_exact(&mut got).unwrap();
            assert_eq!(String::from_utf8_lossy(&got), response);
        }
    }
}
