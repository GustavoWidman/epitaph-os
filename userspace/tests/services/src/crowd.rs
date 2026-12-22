//! What a user without privileges can take from the others: `peer crowd`
//! holds connections, `peer flood` sends notifications and `peer asks` asks
//! about units, each as user 1000, while root goes on using the manager.

use std::fs;
use std::io::{self, Read, Write};
use std::ops::RangeInclusive;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const PEER: &str = "/usr/lib/epitaph/peer";
const STREAMS: &str = "/run/systemd/journal/stdout";
const CONTROL: &str = "/run/systemd/manager";
const NOTIFY: &str = "/run/systemd/notify";
/// How long root waits for anything here.
const PATIENCE: Duration = Duration::from_secs(5);

/// Children that end with their test.
struct Crowd(Vec<Child>);

impl Crowd {
    /// `count` times this program as user 1000.
    fn new(count: usize, arguments: &[&str]) -> io::Result<Crowd> {
        let mut crowd = Crowd(Vec::new());
        for _ in 0..count {
            let child = Command::new(PEER)
                .args(arguments)
                .uid(1000)
                .gid(1000)
                .stdin(Stdio::piped())
                .spawn()?;
            crowd.0.push(child);
        }
        // Time to get to work. The manager may not be able to tell.
        sleep(Duration::from_millis(500));
        Ok(crowd)
    }
}

impl Drop for Crowd {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Connects `count` times to `path` and holds on to what it gets.
pub fn hold(path: &str, count: &str) -> io::Result<()> {
    let count: usize = count.parse().map_err(io::Error::other)?;
    let mut held = Vec::new();
    for _ in 0..count {
        held.push(UnixStream::connect(path)?);
    }
    io::stdin().read_to_end(&mut Vec::new()).map(drop)
}

/// Sends notifications as fast as they are taken.
pub fn notify() -> io::Result<()> {
    let socket = UnixDatagram::unbound()?;
    socket.connect(NOTIFY)?;
    loop {
        socket.send(b"STATUS=flood")?;
    }
}

/// Sends its last words and ends.
pub fn last() -> io::Result<()> {
    let socket = UnixDatagram::unbound()?;
    socket.connect(NOTIFY)?;
    socket.send(b"READY=1\nSTATUS=last words").map(drop)
}

/// What `systemctl` prints, unless it takes too long.
pub fn systemctl(line: &str) -> io::Result<String> {
    let mut child = Command::new("systemctl")
        .args(line.split(' '))
        .stdout(Stdio::piped())
        .spawn()?;
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() > PATIENCE {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::other(format!("systemctl {line} hangs")));
        }
        sleep(Duration::from_millis(2));
    };
    let mut text = String::new();
    child.stdout.take().unwrap().read_to_string(&mut text)?;
    match status.success() {
        true => Ok(text),
        false => Err(io::Error::other(format!("systemctl {line}: {status}"))),
    }
}

/// Hundredths of a second for which the manager has run.
fn ticks() -> io::Result<u64> {
    let text = fs::read_to_string("/proc/1/stat")?;
    let (_, fields) = text.rsplit_once(')').ok_or(io::ErrorKind::InvalidData)?;
    let fields = fields.split_whitespace().skip(11).take(2);
    Ok(fields.filter_map(|field| field.parse::<u64>().ok()).sum())
}

/// KiB of memory that the manager has.
pub fn memory() -> io::Result<u64> {
    let text = fs::read_to_string("/proc/1/status")?;
    let line = text.lines().find_map(|line| line.strip_prefix("VmRSS:"));
    let number = line.and_then(|line| line.split_whitespace().next()?.parse().ok());
    number.ok_or_else(|| io::ErrorKind::InvalidData.into())
}

pub fn ensure(holds: bool, problem: impl FnOnce() -> String) -> io::Result<()> {
    match holds {
        true => Ok(()),
        false => Err(io::Error::other(problem())),
    }
}

/// Holds more connections than the manager has room for.
pub fn crowd() -> io::Result<()> {
    systemctl("start crowd.service")?;
    let streams = Crowd::new(3, &["hold", STREAMS, "400"])?;
    systemctl("restart crowd.service")?;
    // A slow machine is busy with them for a while. A manager that goes round
    // its loop for a listener never has a quiet second.
    let start = Instant::now();
    loop {
        let before = ticks()?;
        sleep(Duration::from_secs(1));
        let spent = ticks()? - before;
        if spent < 30 {
            break;
        }
        ensure(start.elapsed() < Duration::from_secs(15), || {
            format!("the manager ran for {spent} of 100 ticks")
        })?;
    }
    let mut own = UnixStream::connect(STREAMS)?;
    own.write_all(b"crowd\n\n6\n0\n0\n0\n0\nroot is heard\n")?;
    let start = Instant::now();
    loop {
        let log = Command::new("journalctl").args(["-t", "crowd"]).output()?;
        if String::from_utf8_lossy(&log.stdout).contains("root is heard") {
            break;
        }
        ensure(start.elapsed() < PATIENCE, || "root has no stream".into())?;
        sleep(Duration::from_millis(10));
    }
    drop(streams);

    let _control = Crowd::new(1, &["hold", CONTROL, "128"])?;
    systemctl("stop crowd.service")?;
    let _varlink = Crowd::new(1, &["hold", super::varlink::SOCKET, "128"])?;
    super::varlink::denied()
}

/// Notifications that never stop.
pub fn flood() -> io::Result<()> {
    let before = memory()?;
    let _flood = Crowd::new(4, &["notify"])?;
    let mut slowest = Duration::ZERO;
    for _ in 0..20 {
        let start = Instant::now();
        systemctl("show -P LoadState basic.target")?;
        slowest = slowest.max(start.elapsed());
    }
    ensure(slowest < Duration::from_secs(1), || {
        format!("an answer took {slowest:?}")
    })?;
    // It ends right after it says that it is ready.
    for _ in 0..5 {
        systemctl("start last-words.service")?;
        let status = systemctl("show -P StatusText last-words.service")?;
        ensure(status == "last words\n", || format!("it said {status:?}"))?;
        systemctl("stop last-words.service")?;
    }
    let grown = memory()?.saturating_sub(before);
    println!("slowest answer {slowest:?}, {grown} KiB more");
    ensure(grown < 4 << 10, || format!("{grown} KiB more"))
}

/// Questions about units that do not exist.
pub fn asks() -> io::Result<()> {
    const LIST: &str = "list-units --all --plain --no-legend";
    let ask = |from: usize| -> io::Result<Duration> {
        let names = (from..from + 1000).map(|number| format!("nobody{number}"));
        let start = Instant::now();
        let out = Command::new("systemctl")
            .args(["show", "-p", "LoadState"])
            .args(names)
            .uid(1000)
            .gid(1000)
            .output()?;
        let found = String::from_utf8_lossy(&out.stdout);
        let found = found.matches("LoadState=not-found").count();
        ensure(found == 1000, || format!("{found} answers"))?;
        Ok(start.elapsed())
    };
    // The manager lets go of what a question took after it has answered it and
    // when it takes the next one, so it holds several MiB until it has answered
    // two that take little.
    let at_rest = || -> io::Result<(usize, u64)> {
        systemctl(LIST)?;
        Ok((systemctl(LIST)?.lines().count(), memory()?))
    };
    let mut slowest = Duration::ZERO;
    let mut ask_all = |rounds: RangeInclusive<usize>| -> io::Result<()> {
        for round in rounds {
            slowest = slowest.max(ask(round * 1000)?);
        }
        Ok(())
    };
    // Its tables grow with the first rounds, and its allocator keeps some of
    // what it got.
    ask_all(0..=10)?;
    let (units, before) = at_rest()?;
    // 27 bytes left of each name would be more than the limit.
    ask_all(11..=30)?;
    let (left, after) = at_rest()?;
    let grown = after.saturating_sub(before);
    println!("slowest answer {slowest:?}, {before} KiB, then {grown} KiB more");
    ensure(left == units, || format!("{units} units became {left}"))?;
    ensure(grown < 512, || format!("{grown} KiB more"))
}

/// A service whose child stores a descriptor before it does so itself. Both
/// go on running, so that the manager can tell whose the messages are.
pub fn store(who: &str) -> io::Result<()> {
    let null = fs::File::open("/dev/null")?;
    if who == "main" {
        let child = Command::new(PEER)
            .args(["store", "child"])
            .stdout(Stdio::piped())
            .spawn()?;
        let mut sent = child.stdout.ok_or(io::ErrorKind::BrokenPipe)?;
        sent.read_exact(&mut [0])?;
    }
    super::notify(&format!("FDSTORE=1\nFDNAME={who}"), null.as_raw_fd())?;
    match who {
        "main" => super::notify("READY=1", null.as_raw_fd())?,
        _ => {
            io::stdout().write_all(b"s")?;
            io::stdout().flush()?;
        }
    }
    loop {
        std::thread::park();
    }
}
