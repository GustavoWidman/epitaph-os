//! One producer and one independent reader for all four kernel/manager pairs.
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

fn control(method: &str, parameters: &str) {
    let mut peer = UnixStream::connect("/run/systemd/journal/io.systemd.journal").unwrap();
    write!(
        peer,
        "{{\"method\":\"io.systemd.Journal.{method}\",\"parameters\":{parameters}}}\0"
    )
    .unwrap();
    let mut reply = Vec::new();
    BufReader::new(peer).read_until(0, &mut reply).unwrap();
    // Varlink permits an empty reply to omit the parameters member.
    assert!(
        reply == b"{}\0" || reply == b"{\"parameters\":{}}\0",
        "{}",
        String::from_utf8_lossy(&reply)
    );
}

fn sync() {
    control("Synchronize", r#"{"offline":true}"#);
}

enum Sender {
    Stream(UnixStream),
    Datagram(UnixDatagram),
}

impl Sender {
    fn new(mode: &str, tag: &str) -> Self {
        if mode == "stdout" {
            let mut socket = UnixStream::connect("/run/systemd/journal/stdout").unwrap();
            writeln!(socket, "{tag}\n\n6\n0\n0\n0\n0").unwrap();
            return Self::Stream(socket);
        }
        let socket = UnixDatagram::unbound().unwrap();
        let path = if mode == "syslog" {
            "/dev/log"
        } else {
            "/run/systemd/journal/socket"
        };
        socket.connect(path).unwrap();
        Self::Datagram(socket)
    }

    fn send(&mut self, packet: &[u8]) {
        match self {
            Self::Stream(socket) => socket.write_all(packet).unwrap(),
            Self::Datagram(socket) => assert_eq!(socket.send(packet).unwrap(), packet.len()),
        }
    }
}

fn packet(mode: &str, tag: &str, id: &str) -> Vec<u8> {
    match mode {
        "stdout" => format!("{id}\n").into_bytes(),
        "syslog" => format!("<14>{tag}: {id}").into_bytes(),
        "binary" => {
            let mut data = format!("SYSLOG_IDENTIFIER={tag}\nPRIORITY=6\nMESSAGE\n").into_bytes();
            data.extend(4096_u64.to_le_bytes());
            data.extend(id.as_bytes());
            data.push(b'\n');
            data
        }
        _ => {
            let priority = if mode == "crit" { 2 } else { 6 };
            format!("SYSLOG_IDENTIFIER={tag}\nPRIORITY={priority}\nMESSAGE={id}\n").into_bytes()
        }
    }
}

fn reader() -> Command {
    Command::new(if Path::new("/etc/epitaph/journalctl").exists() {
        "/etc/epitaph/journalctl"
    } else {
        "journalctl"
    })
}

fn verify(dir: &str, tag: &str, mut expected: Vec<String>) {
    let output = reader()
        .args(["--no-pager", "--all", "-D", dir, "-t", tag, "-o", "cat"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let mut actual: Vec<_> = text.lines().collect();
    expected.sort_unstable();
    actual.sort_unstable();
    assert_eq!(actual.len(), expected.len(), "{tag} count");
    assert!(actual == expected, "{tag} payload mismatch");
}

fn log(dir: &str, profile: &str, mode: &str, clients: usize, count: usize) {
    let label = format!("{profile}.{mode}{clients}");
    let tag = format!("bench-{label}");
    let packets = |client| {
        let sender = Sender::new(mode, &tag);
        let ids: Vec<_> = (0..count / clients)
            .map(|n| {
                let mut id = format!("{tag}-{client}-{n}");
                if n + 1 == count / clients {
                    id.push_str("-final");
                }
                if mode == "binary" {
                    id.push('\0');
                    id.push_str(&"x".repeat(4096 - id.len()));
                }
                id
            })
            .collect();
        let packets: Vec<_> = ids.iter().map(|id| packet(mode, &tag, id)).collect();
        (sender, ids, packets)
    };
    let mut senders: Vec<_> = (0..clients).map(packets).collect();
    sync();
    // Park each worker on either side of the timed interval. Thread setup
    // and teardown must not be counted as logging or sync time.
    let gate = Barrier::new(clients + 1);
    let (tx, rx) = mpsc::channel();
    let (sent, total) = thread::scope(|scope| {
        for (sender, _, packets) in &mut senders {
            let (gate, tx) = (&gate, tx.clone());
            scope.spawn(move || {
                gate.wait();
                let start = Instant::now();
                for packet in packets {
                    sender.send(packet);
                }
                tx.send((start, Instant::now())).unwrap();
                gate.wait();
            });
        }
        if mode == "burst" {
            thread::sleep(Duration::from_millis(200));
        }
        gate.wait();
        let (mut first, mut last) = rx.recv().unwrap();
        for _ in 1..clients {
            let (start, end) = rx.recv().unwrap();
            first = first.min(start);
            last = last.max(end);
        }
        if mode == "rotate" {
            control("Rotate", "{}");
        }
        sync();
        let total = first.elapsed();
        gate.wait();
        (last - first, total)
    });
    let ids = senders.into_iter().flat_map(|(_, ids, _)| ids).collect();
    verify(dir, &tag, ids);
    if mode != "warm" {
        println!(
            "\nbench {label}.send {} ns",
            sent.as_nanos() / count as u128
        );
        println!(
            "\nbench {label}.total {} ns",
            total.as_nanos() / count as u128
        );
        println!("\nbench {label}.drain {} ns", (total - sent).as_nanos());
    }
}

fn follow(dir: &str, profile: &str) {
    let tag = format!("bench-{profile}.follow1");
    let anchor = format!("bench-{profile}.warm1");
    // Start on the existing warm-up marker, so the follower is ready before
    // the timed burst. The short output fits in the pipe even on a slow host.
    let mut child = reader()
        .args([
            "-D", dir, "-f", "-n", "1", "-o", "cat", "-t", &anchor, "-t", &tag,
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    assert_eq!(
        lines.next().unwrap().unwrap(),
        format!("{anchor}-0-15-final")
    );
    log(dir, profile, "follow", 1, 64);
    for n in 0..64 {
        let suffix = if n == 63 { "-final" } else { "" };
        assert_eq!(
            lines.next().unwrap().unwrap(),
            format!("{tag}-0-{n}{suffix}")
        );
    }
    child.kill().unwrap();
    child.wait().unwrap();
}

fn job(action: &str) -> u128 {
    let start = Instant::now();
    let status = Command::new("systemctl")
        .args([action, "journal-job.service"])
        .status()
        .unwrap();
    assert!(status.success(), "{action} failed");
    start.elapsed().as_nanos()
}

fn units(dir: &str, profile: &str, busy: bool) {
    let mode = if busy { "busy" } else { "idle" };
    let tag = format!("bench-{profile}-{mode}");
    let stop = AtomicBool::new(false);
    let ready = Barrier::new(2);
    let mut samples = [Vec::new(), Vec::new()];
    thread::scope(|scope| {
        if busy {
            scope.spawn(|| {
                let mut sender = Sender::new("native", &tag);
                let mut ids = Vec::new();
                loop {
                    let id = format!("{tag}-{}", ids.len());
                    sender.send(&packet("native", &tag, &id));
                    ids.push(id);
                    if ids.len() == 1 {
                        ready.wait();
                    }
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_micros(250));
                }
                sync();
                verify(dir, &tag, ids);
            });
            ready.wait();
        }
        for _ in 0..32 {
            samples[0].push(job("start"));
            samples[1].push(job("stop"));
        }
        stop.store(true, Ordering::Relaxed);
    });
    for (action, mut values) in ["start", "stop"].into_iter().zip(samples) {
        values.sort_unstable();
        for percentile in [50, 99] {
            let value = values[(values.len() * percentile).div_ceil(100) - 1];
            println!("\nbench {profile}.{mode}.{action}.p{percentile} {value} ns");
        }
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let (profile, dir) = (&args[1], &args[2]);
    log(dir, profile, "warm", 1, 16);
    if profile == "volatile" {
        log(dir, profile, "native", 1, 256);
        return;
    }
    for mode in ["native", "stdout", "syslog"] {
        for clients in [1, 4] {
            log(dir, profile, mode, clients, 256);
        }
    }
    for (mode, count) in [("binary", 64), ("burst", 128), ("crit", 8), ("rotate", 128)] {
        log(dir, profile, mode, 1, count);
    }
    follow(dir, profile);
    job("start");
    job("stop");
    for busy in [false, true] {
        units(dir, profile, busy);
    }
}
