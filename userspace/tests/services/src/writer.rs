//! Keep the same three sockets open across stalls and writer deaths.
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

type State = BTreeMap<String, i64>;

fn output(tool: &str, args: &[&str]) -> io::Result<String> {
    let out = Command::new(tool).args(args).output()?;
    assert!(out.status.success(), "{tool} {args:?}: {out:?}");
    Ok(String::from_utf8(out.stdout).unwrap())
}

fn state() -> io::Result<State> {
    Ok(output("journalctl", &["--writer-state"])?
        .split_whitespace()
        .filter_map(|field| {
            let (key, value) = field.split_once('=')?;
            Some((key.into(), value.parse().ok()?))
        })
        .collect())
}

fn until(mut accept: impl FnMut(&State) -> bool) -> io::Result<State> {
    loop {
        let s = state()?;
        if accept(&s) {
            return Ok(s);
        }
        sleep(Duration::from_millis(20));
    }
}

fn signal(pid: i64, sig: i32) {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    assert!(pid > 1);
    // SAFETY: only integer arguments. The PID belongs to the private writer.
    assert_eq!(unsafe { kill(pid.try_into().unwrap(), sig) }, 0);
}

fn rss() -> io::Result<i64> {
    let status = fs::read_to_string("/proc/1/status")?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .unwrap();
    Ok(line.split_whitespace().next().unwrap().parse().unwrap())
}

struct Inputs {
    stream: UnixStream,
    native: UnixDatagram,
    syslog: UnixDatagram,
}

impl Inputs {
    fn exercise(&mut self, mark: &str) -> io::Result<()> {
        writeln!(self.stream, "stream-{mark}")?;
        self.native
            .send(format!("SYSLOG_IDENTIFIER=drain\nMESSAGE=native-{mark}\n").as_bytes())?;
        self.syslog
            .send(format!("<14>drain: syslog-{mark}").as_bytes())?;
        for (job, expected) in [("start", "active"), ("stop", "inactive")] {
            output("systemctl", &[job, "writer-job.service"])?;
            let active = output(
                "systemctl",
                &["show", "writer-job.service", "-p", "ActiveState"],
            )?;
            assert_eq!(active.trim(), format!("ActiveState={expected}"));
        }
        let lines = output("journalctl", &["-t", "drain", "-n", "3", "-o", "cat"])?;
        for path in ["stream", "native", "syslog"] {
            assert!(
                lines.lines().any(|s| s == format!("{path}-{mark}")),
                "{lines:?}"
            );
        }
        Ok(())
    }

    // A large extra field goes to the writer but does not inflate the
    // recent display ring. Even a stopped writer must not back up send().
    fn flood(&self, priority: u8, count: usize) -> io::Result<()> {
        let data = format!(
            "PRIORITY={priority}\nMESSAGE=flood\nEXTRA={}\n",
            "a".repeat(16 << 10)
        );
        for _ in 0..count {
            self.native.send(data.as_bytes())?;
        }
        Ok(())
    }
}

pub fn run() -> io::Result<()> {
    let denied = Command::new("journalctl")
        .arg("--writer-state")
        .gid(1000)
        .uid(1000)
        .output()?;
    assert!(!denied.status.success() && denied.stdout.is_empty());
    let mut inputs = Inputs {
        stream: UnixStream::connect("/run/systemd/journal/stdout")?,
        native: UnixDatagram::unbound()?,
        syslog: UnixDatagram::unbound()?,
    };
    inputs.stream.write_all(b"drain\n\n6\n0\n0\n0\n0\n")?;
    inputs.native.connect("/run/systemd/journal/socket")?;
    inputs.syslog.connect("/dev/log")?;
    let initial = until(|s| s["ready"] == 1 && s["published"] > 0 && s["queued"] == 0)?;
    let pid = initial["pid"];
    signal(pid, 19);
    while !fs::read_to_string(format!("/proc/{pid}/status"))?
        .lines()
        .any(|l| l.starts_with("State:") && l.contains('T'))
    {
        sleep(Duration::from_millis(5));
    }
    let before = rss()?;
    inputs.flood(6, 192)?;
    let full = until(|s| s["lost"] > initial["lost"] && s["flight"] > 0)?;
    assert!((1800..=1920).contains(&(full["bytes"] >> 10)), "{full:?}");
    let filled = rss()?;
    inputs.flood(6, 384)?;
    inputs.exercise("stopped")?;
    let held = state()?;
    let after = rss()?;
    println!("PID 1 RSS in KiB before, full and held: {before} {filled} {after}, {held:?}");
    assert_eq!(held["pid"], pid);
    assert!(held["lost"] >= full["lost"] + 384);
    assert!(held["ring"] <= 8 << 20 && held["queued"] <= 4096 && held["bytes"] <= 2 << 20);
    // The 2 MiB handoff, the small ring entries, allocator and transient
    // buffers must fit in 4 MiB. Sending another 6 MiB into a full queue
    // should cost only the new ring entries and allocator slack.
    assert!(filled <= before + 4096 && after <= before + 4096 && after <= filled + 1024);
    inputs.flood(2, 16)?;
    let urgent = until(|s| s["urgent"] > held["urgent"])?;
    assert!(urgent["bytes"] > held["bytes"] && urgent["bytes"] <= 2 << 20);

    signal(pid, 9);
    inputs.exercise("killed")?;
    let mut next = until(|s| s["ready"] == 1 && s["pid"] != pid)?;
    assert!(next["uncertain"] >= initial["uncertain"] + urgent["flight"]);
    for mark in ["first", "second", "third", "fourth", "fifth"] {
        let pid = next["pid"];
        signal(pid, 9);
        inputs.exercise(mark)?;
        if mark == "fifth" {
            // This round has a 3.2 s backoff. The jobs and three reads
            // must finish before there is a writer to service them.
            let down = state()?;
            assert_eq!((down["pid"], down["ready"]), (0, 0), "{down:?}");
        }
        next = until(|s| s["ready"] == 1 && s["pid"] != pid)?;
    }
    assert_eq!(next["starts"], initial["starts"] + 6);
    inputs.exercise("restarted")?;
    inputs
        .native
        .send(b"PRIORITY=2\nMESSAGE=writer-back-online\n")?;
    let done = until(|s| s["synced"] > next["synced"] && s["queued"] == 0)?;
    assert!(done["published"] >= done["synced"]);
    let root = "/run/log/journal";
    let machine = fs::read_dir(root)?.next().unwrap()?.path();
    let bytes = fs::read(machine.join("system.journal"))?;
    let marker = b"MESSAGE=writer-back-online";
    assert!(bytes.windows(marker.len()).any(|w| w == marker));
    Ok(())
}

pub fn passed() -> io::Result<()> {
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};
    unsafe extern "C" {
        fn memfd_create(name: *const std::ffi::c_char, flags: u32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    let socket = UnixDatagram::unbound()?;
    socket.connect("/run/systemd/journal/socket")?;
    let original = until(|s| s["ready"] == 1)?;
    let pid = original["pid"];
    signal(pid, 19);
    // SAFETY: MFD_ALLOW_SEALING, with a live terminated name.
    let fd = unsafe { memfd_create(c"journal".as_ptr().cast(), 2) };
    assert!(fd >= 0);
    // SAFETY: a fresh descriptor, owned here.
    let mut sealed = unsafe { File::from_raw_fd(fd) };
    sealed.write_all(b"SYSLOG_IDENTIFIER=passed\nMESSAGE=sealed\nBLOB\n")?;
    sealed.write_all(&300000u64.to_le_bytes())?;
    sealed.write_all(&vec![0; 300000])?;
    sealed.write_all(b"\n\nSYSLOG_IDENTIFIER=passed\nMESSAGE=second\n")?;
    // SAFETY: F_ADD_SEALS and four integer seal bits.
    assert_eq!(unsafe { fcntl(fd, 1033, 15) }, 0);
    super::send_fd(&socket, b"", fd)?;
    let temp = "/tmp/passed-journal";
    fs::write(temp, b"SYSLOG_IDENTIFIER=passed\nMESSAGE=mutable\n")?;
    let regular = File::open(temp)?;
    super::send_fd(&socket, b"", regular.as_raw_fd())?;
    let bad = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open("/tmp/truncated-journal")?;
    (&bad).write_all(b"SYSLOG_IDENTIFIER=passed\nMESSAGE=wrong\nBAD\n\x01")?;
    super::send_fd(&socket, b"", bad.as_raw_fd())?;
    let large = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open("/tmp/large-journal")?;
    large.set_len((16 << 20) + 1)?;
    super::send_fd(&socket, b"", large.as_raw_fd())?;
    super::send_fd(&socket, b"", socket.as_raw_fd())?;
    for _ in 0..12 {
        super::send_fd(&socket, b"", socket.as_raw_fd())?;
    }
    until(|s| s["rejected"] > original["rejected"])?;
    assert_eq!(output("journalctl", &["-t", "passed", "-o", "cat"])?, "");
    signal(pid, 18);
    let done = until(|s| s["queued"] == 0 && s["rejected"] >= original["rejected"] + 15)?;
    assert_eq!(done["pid"], pid);
    assert_eq!(
        output("journalctl", &["-t", "passed", "-o", "cat"])?,
        "sealed\nsecond\nmutable\n"
    );
    Ok(())
}
