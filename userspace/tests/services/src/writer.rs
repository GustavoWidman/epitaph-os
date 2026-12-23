//! Keep the same three sockets open across stalls and writer deaths.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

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

/// Another writer that has caught up, or programs may have to wait for it.
fn recovered(pid: i64) -> io::Result<State> {
    until(|s| s["ready"] == 1 && s["pid"] != pid && s["queued"] == 0)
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
    // recent display ring. A stopped writer backs up send() for a while,
    // but not for good.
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
    // This one dies with a full queue, those after it with an empty one.
    assert!(urgent["queued"] > 0 && urgent["flight"] > 0, "{urgent:?}");

    signal(pid, 9);
    inputs.exercise("killed")?;
    let mut next = recovered(pid)?;
    assert!(next["uncertain"] >= initial["uncertain"] + urgent["flight"]);
    // The delay doubles with each round, from what the tests before this one
    // left it at, and is at least 3.2 s in the fifth. The jobs and the three
    // reads must finish before there is a writer to service them.
    let mut rounds = 0;
    loop {
        rounds += 1;
        let pid = next["pid"];
        signal(pid, 9);
        inputs.exercise(&format!("round-{rounds}"))?;
        let down = state()?;
        next = recovered(pid)?;
        if rounds >= 3 && (down["pid"], down["ready"]) == (0, 0) {
            break;
        }
        assert!(rounds < 5, "{down:?}");
    }
    assert_eq!(next["starts"], initial["starts"] + 1 + rounds);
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
    // Maintenance and publication barriers must neither fail for the
    // earlier loss nor consume the indication owed to the next root sync.
    for op in ["--flush", "--rotate", "--relinquish-var"] {
        output("journalctl", &[op])?;
    }
    assert!(Command::new("journalctl")
        .arg("--sync")
        .uid(1000)
        .gid(1000)
        .output()?
        .status
        .success());
    assert!(!Command::new("journalctl")
        .arg("--sync")
        .output()?
        .status
        .success());
    output("journalctl", &["--sync"])?;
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
        "sealed\nsecond\nmutable\nwrong\n"
    );
    Ok(())
}

pub fn barrier() -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let machine = fs::read_to_string("/etc/machine-id")?;
    let file = format!("/run/log/journal/{}/system.journal", machine.trim());
    let native = UnixDatagram::unbound()?;
    native.connect("/run/systemd/journal/socket")?;
    let syslog = UnixDatagram::unbound()?;
    syslog.connect("/dev/log")?;
    let mut previous = 0;
    let mut verify = |text: &str| -> io::Result<()> {
        output("journalctl", &["--sync"])?;
        let data = fs::read(&file)?;
        let confirmed = state()?;
        assert!(confirmed["synced"] > previous, "{text}: {confirmed:?}");
        previous = confirmed["synced"];
        assert!(
            data.windows(text.len()).any(|w| w == text.as_bytes()),
            "{text}"
        );
        Ok(())
    };
    native.send(b"MESSAGE=native-fence\n")?;
    verify("MESSAGE=native-fence")?;
    syslog.send(b"<14>test: syslog-fence")?;
    verify("MESSAGE=syslog-fence")?;
    let mut stream = UnixStream::connect("/run/systemd/journal/stdout")?;
    stream.write_all(b"fences\n\n6\n0\n0\n0\n0\nstream-fence\n")?;
    verify("MESSAGE=stream-fence")?;
    // The manager may have read the first of two already, and Linux stamps
    // them by a clock that runs ahead of the one that a sync goes by.
    for number in 0..100 {
        fs::write("/dev/kmsg", b"<3>test: before the fence\n")?;
        fs::write("/dev/kmsg", format!("<3>test: kernel-fence-{number};\n"))?;
        verify(&format!("kernel-fence-{number};"))?;
    }
    fs::write("/tmp/input-fence", b"MESSAGE=file-fence\nEXTRA=file-data\n")?;
    let input = fs::File::open("/tmp/input-fence")?;
    super::send_fd(&native, b"", input.as_raw_fd())?;
    verify("EXTRA=file-data")?;
    for (operation, ok) in [
        ("--sync", true),
        ("--flush", false),
        ("--rotate", false),
        ("--relinquish-var", false),
    ] {
        let status = Command::new("journalctl")
            .arg(operation)
            .uid(1000)
            .gid(1000)
            .output()?;
        assert_eq!(status.status.success(), ok, "{operation}: {status:?}");
    }
    output("journalctl", &["--rotate"])?;
    // Exercise the journal socket with the caller's real peer credentials.
    let denied = Command::new("/usr/lib/epitaph/peer")
        .arg("journal-permissions")
        .uid(1000)
        .gid(1000)
        .output()?;
    assert!(denied.status.success(), "{denied:?}");
    journal_parameters(true)?;
    reserved_slots()
}

/// Lets a process have no descriptor from `count` on.
pub fn open_files(pid: u64, count: u64) -> io::Result<()> {
    const RLIMIT_NOFILE: u64 = 7;
    let limits = [count, 4096];
    let args = [pid, RLIMIT_NOFILE, limits.as_ptr() as u64, 0];
    let set = cases::raw::call(cases::raw::Sys::prlimit64, args);
    set.map(drop).map_err(io::Error::from_raw_os_error)
}

/// What each of the journal's files holds.
fn files() -> io::Result<Vec<String>> {
    let machine = fs::read_to_string("/etc/machine-id")?;
    let files = fs::read_dir(format!("/run/log/journal/{}", machine.trim()))?;
    files
        .map(|file| Ok(String::from_utf8_lossy(&fs::read(file?.path())?).into_owned()))
        .collect()
}

/// The numbers in `sync-<number>;` in the journal's files.
fn stored() -> io::Result<BTreeSet<u32>> {
    let mut found = BTreeSet::new();
    for text in files()? {
        for part in text.split("MESSAGE=sync-").skip(1) {
            let number = part.split(';').next().unwrap_or_default();
            found.extend(number.parse::<u32>());
        }
    }
    Ok(found)
}

/// Waits until the writer has caught up after a loss, and then until the
/// journal's files tell of all that is missing.
pub fn lost() -> io::Result<()> {
    let state = until(|s| s["ready"] == 1 && s["lost"] > 0 && s["queued"] == 0)?;
    let start = "MESSAGE=journal writer lost or could not confirm ";
    let end = format!(" records, {} since boot", state["lost"]);
    let tells = |text: &String| {
        let mut notices = text.split(start).skip(1);
        notices.any(|n| {
            n.trim_start_matches(|c: char| c.is_ascii_digit())
                .starts_with(&end)
        })
    };
    while !files()?.iter().any(tells) {
        sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// Writes as many lines, each by itself, and leaves in `longest` for how
/// many milliseconds one of them was held at most. The lines are long, so
/// that a thousand of them fill the socket.
pub fn lines(count: u32, longest: &str) -> io::Result<()> {
    let mut held = Duration::ZERO;
    for number in 0..count {
        let line = format!("line-{number:0>200}\n");
        let start = Instant::now();
        io::stdout().write_all(line.as_bytes())?;
        held = held.max(start.elapsed());
    }
    fs::write(longest, held.as_millis().to_string())
}

/// Writes a burst to the unit's own output and to both sockets, asks for a
/// sync right away and looks for every line in the files. The manager takes
/// 64 datagrams of a socket at a time, so it can be behind when the call comes.
pub fn sync(rounds: u32, burst: u32) -> io::Result<()> {
    let native = UnixDatagram::unbound()?;
    native.connect("/run/systemd/journal/socket")?;
    let syslog = UnixDatagram::unbound()?;
    syslog.connect("/dev/log")?;
    for round in 0..rounds {
        let first = round * 3 * burst;
        let written = first + 3 * burst;
        let packets = |number: u32, start: &str| -> Vec<String> {
            let numbers = (first + number..written).step_by(3);
            numbers.map(|n| format!("{start}sync-{n};\n")).collect()
        };
        let lines = packets(0, "").concat();
        let send = |socket: &UnixDatagram, packets: Vec<String>| {
            let mut sent = packets.iter().map(|packet| socket.send(packet.as_bytes()));
            sent.all(|sent| sent.is_ok())
        };
        // All at once, or the manager keeps up.
        let sent = std::thread::scope(|scope| {
            let syslog = scope.spawn(|| send(&syslog, packets(1, "<14>test: ")));
            let native = scope.spawn(|| send(&native, packets(2, "MESSAGE=")));
            let output = io::stdout().write_all(lines.as_bytes());
            syslog.join().unwrap() && native.join().unwrap() && output.is_ok()
        });
        assert!(sent);
        let mut link = UnixStream::connect("/run/systemd/journal/io.systemd.journal")?;
        link.write_all(
            b"{\"method\":\"io.systemd.Journal.Synchronize\",\"parameters\":{\"offline\":true}}\0",
        )?;
        let mut reply = String::new();
        link.read_to_string(&mut reply)?;
        assert!(
            reply.contains("\"parameters\":{}"),
            "round {round}: {reply}"
        );
        let stored = stored()?;
        let missing: Vec<u32> = (0..written).filter(|n| !stored.contains(n)).collect();
        assert!(missing.is_empty(), "round {round} lacks {missing:?}");
    }
    Ok(())
}

pub fn journal_parameters(root: bool) -> io::Result<()> {
    for (parameters, ok) in [
        ("{}", true),
        (r#"{"offline":true}"#, root),
        (r#"{"offline":false}"#, true),
        (r#"{"offline":"bad"}"#, false),
    ] {
        let mut peer = UnixStream::connect("/run/systemd/journal/io.systemd.journal")?;
        write!(
            peer,
            "{{\"method\":\"io.systemd.Journal.Synchronize\",\"parameters\":{parameters}}}\0"
        )?;
        let mut data = String::new();
        peer.read_to_string(&mut data)?;
        assert_eq!(data.contains("\"parameters\":{}"), ok, "{data}");
    }
    Ok(())
}

// With the writer stopped only the excess request can receive a reply.
// Connections can be dispatched in any order, including coalesced calls.
fn fill_slots(method: &str, slots: usize) -> io::Result<Vec<UnixStream>> {
    let mut peers = Vec::new();
    for _ in 0..=slots {
        let mut s = UnixStream::connect("/run/systemd/journal/io.systemd.journal")?;
        write!(
            s,
            "{{\"method\":\"io.systemd.Journal.{method}\",\"parameters\":{{}}}}\0"
        )?;
        s.set_nonblocking(true)?;
        peers.push(s);
    }
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        for i in 0..peers.len() {
            let mut byte = [0];
            match peers[i].read_exact(&mut byte) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                other => other?,
            }
            let mut excess = peers.swap_remove(i);
            excess.set_nonblocking(false)?;
            let mut reply = byte.to_vec();
            excess.read_to_end(&mut reply)?;
            let reply = String::from_utf8_lossy(&reply);
            assert!(reply.contains("\"errno\":16}"), "{method}: {reply}");
            return Ok(peers);
        }
        sleep(Duration::from_millis(10));
    }
    Err(io::Error::other(format!(
        "{method} did not reach its client limit"
    )))
}

fn check_slots(peers: Vec<UnixStream>) -> io::Result<()> {
    for mut s in peers {
        s.set_nonblocking(false)?;
        let mut reply = String::new();
        s.read_to_string(&mut reply)?;
        assert_eq!(reply, "{\"parameters\":{}}\0");
    }
    Ok(())
}

pub fn user_slots() -> io::Result<()> {
    let peers = fill_slots("Synchronize", 24)?;
    println!("ready");
    check_slots(peers)
}

fn reserved_slots() -> io::Result<()> {
    use std::process::Stdio;
    let pid = state()?["pid"];
    signal(pid, 19);
    let result = (|| -> io::Result<_> {
        let mut child = Command::new("/usr/lib/epitaph/peer")
            .arg("journal-slots")
            .uid(1000)
            .gid(1000)
            .stdout(Stdio::piped())
            .spawn()?;
        let mut ready = [0; 6];
        child.stdout.take().unwrap().read_exact(&mut ready)?;
        assert_eq!(&ready, b"ready\n");
        Ok((child, fill_slots("FlushToVar", 8)?))
    })();
    signal(pid, 18);
    let (mut child, peers) = result?;
    check_slots(peers)?;
    assert!(child.wait()?.success());
    Ok(())
}
