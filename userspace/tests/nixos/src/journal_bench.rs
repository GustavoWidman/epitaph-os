//! One producer and one independent reader for all four kernel/manager pairs.
use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

// Write the leading newline and sample together. A console prompt
// between the two would turn the sample into an unrecognized line.
fn report(label: &str, part: &str, value: impl std::fmt::Display, unit: &str) {
    let line = format!("\nbench {label}.{part} {value} {unit}\n");
    std::io::stdout().lock().write_all(line.as_bytes()).unwrap();
}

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

// Time the blocking retry only after a full socket. A slow
// successful call alone is not evidence of backpressure.
#[derive(Default, Copy, Clone)]
struct Stalls {
    count: u64,
    wait: Duration,
}

const COUNTERS: [&str; 5] = [
    "rotations",
    "spare_hits",
    "spare_misses",
    "archive_joins",
    "join_ns",
];

enum Snapshot {
    Writer { pid: u64, values: [u64; 5] },
    // The other manager exposes no worker statistics. Count new archive
    // names instead of subtracting directory sizes across a vacuum.
    Archives(BTreeSet<String>),
}

impl Snapshot {
    fn read(dir: &str) -> Self {
        if Path::new("/etc/epitaph/journalctl").exists() {
            let output = Command::new("journalctl")
                .arg("--writer-state")
                .output()
                .unwrap();
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout).unwrap();
            let get = |key| {
                text.split_whitespace()
                    .filter_map(|s| s.split_once('='))
                    .find(|(name, _)| *name == key)
                    .unwrap()
                    .1
                    .parse::<u64>()
                    .unwrap()
            };
            Self::Writer {
                pid: get("pid"),
                values: COUNTERS.map(get),
            }
        } else {
            Self::Archives(
                std::fs::read_dir(dir)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().into_string().unwrap())
                    .filter(|s| s.contains('@') && s.ends_with(".journal"))
                    .collect(),
            )
        }
    }

    fn report(self, dir: &str, label: &str, stalls: Stalls) {
        let emit = |key, value: u64, unit| report(label, key, value, unit);
        emit("stalls", stalls.count, "events");
        emit("stall_ns", stalls.wait.as_nanos() as u64, "wait-ns");
        match (self, Self::read(dir)) {
            (
                Self::Writer { pid, values },
                Self::Writer {
                    pid: end,
                    values: after,
                },
            ) => {
                assert_eq!(pid, end, "writer restarted");
                for ((name, first), last) in COUNTERS.into_iter().zip(values).zip(after) {
                    emit(
                        name,
                        last.checked_sub(first).unwrap(),
                        if name == "join_ns" {
                            "wait-ns"
                        } else {
                            "events"
                        },
                    );
                }
            }
            (Self::Archives(before), Self::Archives(after)) => {
                emit(
                    "rotations",
                    after.difference(&before).count() as u64,
                    "events",
                );
            }
            _ => unreachable!(),
        }
    }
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

    fn send(&mut self, mut packet: &[u8], stalls: &mut Stalls) {
        let fd = match self {
            Self::Stream(s) => s.as_raw_fd(),
            Self::Datagram(s) => s.as_raw_fd(),
        };
        while !packet.is_empty() {
            let send = |flags| loop {
                // SAFETY: the socket and packet remain live through send.
                let n = unsafe {
                    libc::send(
                        fd,
                        packet.as_ptr().cast(),
                        packet.len(),
                        flags | libc::MSG_NOSIGNAL,
                    )
                };
                if n >= 0 {
                    return Ok(n as usize);
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            };
            let n = match send(libc::MSG_DONTWAIT) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // POLLOUT need not mean the whole datagram fits. Let the
                    // kernel wait for this packet instead of spinning on poll.
                    let start = Instant::now();
                    let sent = send(0).unwrap();
                    stalls.wait += start.elapsed();
                    stalls.count += 1;
                    sent
                }
                Err(e) => panic!("send failed: {e}"),
            };
            assert_ne!(n, 0);
            if matches!(self, Self::Datagram(_)) {
                assert_eq!(n, packet.len());
            }
            packet = &packet[n..];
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
    let before = Snapshot::read(dir);
    // Park each worker on either side of the timed interval. Thread setup
    // and teardown must not be counted as logging or sync time.
    let gate = Barrier::new(clients + 1);
    let (tx, rx) = mpsc::channel();
    let mut stalls = vec![Stalls::default(); clients];
    let (sent, total) = thread::scope(|scope| {
        for ((sender, _, packets), blocked) in senders.iter_mut().zip(&mut stalls) {
            let (gate, tx) = (&gate, tx.clone());
            scope.spawn(move || {
                gate.wait();
                let start = Instant::now();
                for packet in packets {
                    sender.send(packet, blocked);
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
    if mode != "warm" {
        let mut sum = Stalls::default();
        for s in stalls {
            sum.wait += s.wait;
            sum.count += s.count;
        }
        before.report(dir, &label, sum);
    }
    let ids = senders.into_iter().flat_map(|(_, ids, _)| ids).collect();
    verify(dir, &tag, ids);
    if mode != "warm" {
        report(&label, "send", sent.as_nanos() / count as u128, "ns");
        report(&label, "total", total.as_nanos() / count as u128, "ns");
        report(&label, "drain", (total - sent).as_nanos(), "ns");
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
    let before = Snapshot::read(dir);
    let mut stalls = Stalls::default();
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
                    sender.send(&packet("native", &tag, &id), &mut stalls);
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
    if !busy {
        sync();
    }
    before.report(dir, &format!("{profile}.{mode}"), stalls);
    for (action, mut values) in ["start", "stop"].into_iter().zip(samples) {
        values.sort_unstable();
        for percentile in [50, 99] {
            let value = values[(values.len() * percentile).div_ceil(100) - 1];
            report(
                &format!("{profile}.{mode}.{action}"),
                &format!("p{percentile}"),
                value,
                "ns",
            );
        }
    }
}

// Process totals include all threads. Do not charge PID 1 for reaped
// children or count a journal worker thread a second time.
fn cpu(pid: u32) -> (u64, u64) {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // comm can contain spaces and closing parentheses. State is field 3.
    let mut fields = stat.rsplit_once(')').unwrap().1.split_ascii_whitespace();
    let mut field = |skip| fields.nth(skip).unwrap().parse::<u64>().unwrap();
    let ticks = field(14 - 3) + field(0);
    let start = field(22 - 16);
    (start, ticks)
}

fn idle_cpu(profile: &str, journal: u32) {
    assert!(journal > 1);
    // SAFETY: sysconf takes only the clock tick selector.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    assert!(hz > 0);
    let pids = [1, journal];
    let before = pids.map(cpu);
    let start = Instant::now();
    thread::sleep(Duration::from_secs(2));
    let elapsed = start.elapsed().as_secs_f64();
    let after = pids.map(cpu);
    let [manager, daemon] = [0, 1].map(|i| {
        assert_eq!(before[i].0, after[i].0, "process replaced during idle");
        let ticks = after[i].1.checked_sub(before[i].1).unwrap();
        ticks as f64 * 1000.0 / hz as f64 / elapsed
    });
    let label = format!("{profile}.idle");
    report(&label, "pid1", manager, "cpu-ms/s");
    report(&label, "journal", daemon, "cpu-ms/s");
    report(&label, "combined", manager + daemon, "cpu-ms/s");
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
    idle_cpu(profile, args[3].parse().unwrap());
}
