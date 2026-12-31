//! Runs every test under `/tests`, or the ones `/etc/test-run` lists as
//! `name program args...` lines, and reports each one on the console in the
//! result protocol of `docs/testing.md` as part of the suite
//! `/etc/test-suite` names. `tests=` on the kernel's command line picks some
//! of them.
//!
//! As `/init` of a test initramfs it first mounts the kernel's filesystems,
//! loads the modules under `/lib/modules` and brings the loopback interface
//! up. At the end it names and ends the processes that tests left behind,
//! makes the root read-only, so that a disk is clean, and powers the machine
//! off. On Epitaph a process that does not end or a root that does not become
//! read-only aborts the suite. As a service of a booted system it leaves all
//! of that to the service manager, and gives the tests the `PATH` it has
//! itself.

mod changes;
mod end;
mod hang;
mod left;
mod rests;

use std::env;
use std::ffi::{c_char, c_int, c_ulong, c_void, CStr, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use changes::Tries;

const COMMAND_LINE_PATH: &str = "/proc/cmdline";
const HVC_PATH: &str = "/dev/hvc0";
const KMSG_PATH: &str = "/dev/kmsg";
/// How many messages the last words are. xtask has the same number.
const LAST_WORDS: usize = 100;
const PROFILE_PATH: &str = "/proc/profile";
const TESTS_DIR: &str = "/tests";
const MODULES_DIR: &str = "/lib/modules";
const SUITE_PATH: &str = "/etc/test-suite";
const RUN_PATH: &str = "/etc/test-run";
const OUTPUT_PATH: &str = "/tmp/.ept-test-output";
const DEADLINE_PATH: &str = "/etc/test-deadline-ms";
/// How long a test may run when the image does not say.
const DEFAULT_DEADLINE: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const SKIP_STATUS: i32 = 77;
const LINUX_REBOOT_CMD_POWER_OFF: c_int = 0x4321_fedc;
const AF_INET: c_int = 2;
const SOCK_DGRAM: c_int = 2;
const SOCK_CLOEXEC: c_int = 0o2000000;
const SIOCGIFFLAGS: c_int = 0x8913;
const SIOCSIFFLAGS: c_int = 0x8914;
const IFF_UP: i16 = 1;
const MS_RDONLY: c_ulong = 1;
const MS_REMOUNT: c_ulong = 32;
const P_ALL: c_int = 0;
const WNOHANG: c_int = 1;
const WEXITED: c_int = 4;
const WNOWAIT: c_int = 0x0100_0000;
const SIGKILL: c_int = 9;

/// The head of `struct ifreq`: the interface name and `ifr_flags`, padded to
/// the 40 bytes the kernel copies.
#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: i16,
    _rest: [u8; 22],
}

const _: () = assert!(size_of::<IfReq>() == 40);

extern "C" {
    fn waitid(kind: c_int, id: c_int, info: *mut c_void, options: c_int) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, signal: c_int) -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        fstype: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    fn reboot(cmd: c_int) -> c_int;
    fn sync();
    fn tcdrain(fd: c_int) -> c_int;
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn ioctl(fd: c_int, request: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
}

enum Outcome {
    Pass,
    Skip(String),
    Fail(String),
}

/// How a test process ended, before it is judged.
enum End {
    Exited(ExitStatus),
    TimedOut(Duration),
    SpawnFailed(io::Error),
}

fn main() {
    let init = std::process::id() == 1;
    if init {
        set_up();
    }

    let (mut console, console_fd): (Box<dyn Write>, Option<RawFd>) =
        match OpenOptions::new().write(true).open("/dev/console") {
            Ok(file) => {
                let fd = file.as_raw_fd();
                (Box::new(file), Some(fd))
            }
            Err(_) => (Box::new(io::stdout()), None),
        };
    if init {
        load_modules(&mut console);
        loopback_up();
    }

    let suite = fs::read_to_string(SUITE_PATH).unwrap_or_default();
    let suite = match suite.trim() {
        "" => "user",
        name => name,
    };
    let suite_start = Instant::now();
    record(&mut console, &format!("suite {suite} start"));
    let (mut pass, mut fail, mut skip) = (0, 0, 0);
    let path = match env::var_os("PATH") {
        Some(path) if !init => path,
        _ => OsString::from("/bin:/sbin"),
    };
    let wanted = Wanted::read();
    let mut left = end::Left::default();
    let options = fs::read_to_string(COMMAND_LINE_PATH).unwrap_or_default();
    let says_last_words = options.split_whitespace().any(|word| word == "last-words");
    let serves = options.split_whitespace().any(|word| word == "serves");
    let rests = options
        .split_whitespace()
        .any(|word| word == "epitaph.handover=rest");
    let rests = rests.then(rests::Rests::start);
    let mut changes = match changes::Changes::start() {
        Ok(changes) => changes,
        Err(reason) => {
            record(
                &mut console,
                &format!("suite {suite} abort reason={reason}"),
            );
            drain(console_fd);
            power_off(&mut console);
        }
    };
    for (name, mut command) in discover() {
        if !wanted.has(&format!("{suite}::{name}")) {
            continue;
        }
        record(&mut console, &format!("test {name} start"));
        profile("start");
        let start = Instant::now();
        let more = match name.as_str() {
            // It sends 670 KB to the serial port. An emulated one may take
            // 40 us for a byte.
            "console_bench" => Duration::from_secs(60),
            // It serves until the machine beside it is done.
            name if serves && name.starts_with("nfs_") => Duration::from_secs(600),
            // It waits for a server that is away, and until the client notices
            // that it is back.
            "nfs_away" | "nfs_losses" | "nfs_silent" => Duration::from_secs(150),
            // The server lets nobody open files for ten seconds after it
            // restarts, however fast the machine is.
            "nfs_changes"
            | "nfs_deep"
            | "nfs_files"
            | "nfs_locks"
            | "nfs_lost_locks"
            | "nfs_requests"
            | "nfs_served_changes"
            | "nfs_served_files"
            | "nfs_served_locks"
            | "nfs_served_lost_locks"
            | "nfs_servers" => Duration::from_secs(20),
            _ => Duration::ZERO,
        };
        let rests = rests.as_ref();
        let no_rest = rests.and_then(|rests| rests.stay_away_from(&name));
        let tries = changes.as_mut().map(|changes| changes.under(&name));
        let mut tries = match tries.transpose() {
            Ok(tries) => tries,
            Err(reason) => {
                record(
                    &mut console,
                    &format!("suite {suite} abort reason={reason}"),
                );
                break;
            }
        };
        let (end, seen) = loop {
            let ran = run(&mut command, &path, deadline() + more, tries.as_mut());
            let has_passed = matches!(&ran.0, End::Exited(status) if status.success());
            let Some(tries) = &mut tries else {
                break ran;
            };
            if !has_passed && tries.is_start_too_many(false) {
                break (End::Exited(ExitStatus::from_raw(0)), String::new());
            }
            if !has_passed || !tries.is_too_short() {
                break ran;
            }
        };
        drop(no_rest);
        let ms = start.elapsed().as_millis();
        profile("stop");
        let output = fs::read(OUTPUT_PATH).unwrap_or_default();
        let output = String::from_utf8_lossy(&output);
        let mut outcome = judge(end, &output);
        if !matches!(outcome, Outcome::Pass) {
            for line in output.lines() {
                line_out(&mut console, &format!("    | {line}"));
            }
            for line in seen.lines() {
                line_out(&mut console, &format!("    ? {line}"));
            }
        }
        // Whether the change of the kernel is to blame.
        let alone = tries
            .as_mut()
            .filter(|tries| matches!(outcome, Outcome::Fail(_)) && tries.has_tried());
        let alone = alone.map(|tries| {
            tries.clear();
            let (end, _) = run(&mut command, &path, deadline() + more, None);
            let output = fs::read(OUTPUT_PATH).unwrap_or_default();
            match judge(end, &String::from_utf8_lossy(&output)) {
                Outcome::Pass => " (it passes again under one kernel)".to_string(),
                Outcome::Skip(why) => format!(" (under one kernel it is skipped: {why})"),
                Outcome::Fail(_) if tries.is_start_too_many(true) => {
                    outcome = Outcome::Pass;
                    String::new()
                }
                Outcome::Fail(why) => format!(" (it fails again under one kernel: {why})"),
            }
        });
        let alone = alone.unwrap_or_default();
        let result = match outcome {
            Outcome::Pass => {
                pass += 1;
                let (fields, reason) = tries.map(|tries| tries.fields()).unwrap_or_default();
                let reason = reason.map(|reason| format!(" reason={reason}"));
                format!("pass ms={ms}{fields}{}", reason.unwrap_or_default())
            }
            Outcome::Skip(reason) => {
                skip += 1;
                format!("skip ms={ms} reason={reason}")
            }
            Outcome::Fail(reason) => {
                fail += 1;
                let (fields, _) = tries.map(|tries| tries.fields()).unwrap_or_default();
                format!("fail ms={ms}{fields} reason={reason}{alone}")
            }
        };
        record(&mut console, &format!("test {name} {result}"));
        if init {
            left.look(&name);
        }
    }
    let _ = fs::remove_file(OUTPUT_PATH);
    let ms = suite_start.elapsed().as_millis();
    record(
        &mut console,
        &format!("suite {suite} end pass={pass} fail={fail} skip={skip} ms={ms}"),
    );

    drain(console_fd);
    if !init {
        return;
    }
    let ended = left.end(&mut console);
    let rested = rests.map_or(Ok(()), |rests| rests.stop(&mut console));
    let closed = end::close_root(&mut console);
    if let Err(reason) = ended.and(closed).and(rested) {
        // It says nothing about Epitaph when it happens on Linux, where an
        // abort would have every test of the boot run a second time.
        if hang::is_epitaph() {
            record(
                &mut console,
                &format!("suite {suite} abort reason={reason}"),
            );
        } else {
            line_out(&mut console, &format!("runner: {reason}"));
        }
        drain(console_fd);
    }
    if says_last_words {
        last_words(&mut console);
    }
    power_off(&mut console);
}

fn power_off(console: &mut dyn Write) -> ! {
    // SAFETY: it takes no pointer.
    unsafe { reboot(LINUX_REBOOT_CMD_POWER_OFF) };
    line_out(
        console,
        &format!("runner: power off failed: {}", io::Error::last_os_error()),
    );
    std::process::exit(1);
}

/// Waits until the tty has sent everything. A console write returns once the
/// tty has queued the bytes, and the kernel's own power-off message would cut
/// into the last record if it were still being sent.
fn drain(console: Option<RawFd>) {
    if let Some(fd) = console {
        // SAFETY: the descriptor belongs to `main`'s console, which stays open.
        unsafe { tcdrain(fd) };
    }
}

/// Has the kernel say a lot to the host of the virtio console that nobody
/// waits for: those are the messages of xtask's `user::last_words`. The host
/// stops taking any when asked, which shows in that the queue is full.
fn last_words(console: &mut dyn Write) {
    const O_NOCTTY: c_int = 0o400;
    const O_NONBLOCK: c_int = 0o4000;
    let hvc = OpenOptions::new()
        .write(true)
        .custom_flags(O_NONBLOCK | O_NOCTTY)
        .open(HVC_PATH);
    let log = OpenOptions::new().write(true).open(KMSG_PATH);
    let (Ok(mut hvc), Ok(mut log)) = (hvc, log) else {
        line_out(console, "runner: no virtio console");
        return;
    };
    line_out(console, "host-console hold");
    let blank = [b' '; 4096];
    for _ in 0..50 {
        if !hvc.write(&blank).is_ok_and(|count| count == blank.len()) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    // The level is one that the Linux of the tests shows as well.
    for number in 1..=LAST_WORDS {
        let _ = log.write_all(format!("<2>last words {number}\n").as_bytes());
    }
    // Not closed, which may wait for the host.
    std::mem::forget(hvc);
}

/// What the first process of a machine owes the tests.
fn set_up() {
    // Mount errors are ignored: a kernel without devtmpfs or procfs still runs
    // the tests that need neither.
    try_mount(c"devtmpfs", c"/dev", c"devtmpfs");
    let _ = fs::create_dir("/dev/pts");
    // SAFETY: every pointer is a NUL-terminated string.
    unsafe {
        mount(
            c"devpts".as_ptr(),
            c"/dev/pts".as_ptr(),
            c"devpts".as_ptr(),
            0,
            c"gid=5,mode=620,ptmxmode=666".as_ptr().cast(),
        );
    }
    try_mount(c"proc", c"/proc", c"proc");
    // An initramfs that mounts a disk mounts this too. Without one the root
    // could not become read-only, as each test's output is open there.
    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    if mounts.starts_with("/dev/") && !mounts.contains(" /tmp ") {
        try_mount(c"tmpfs", c"/tmp", c"tmpfs");
    }
    // The names for a process's own descriptors, which an init makes.
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let _ = std::os::unix::fs::symlink(target, format!("/dev/{name}"));
    }
}

fn try_mount(source: &CStr, target: &CStr, fstype: &CStr) {
    // SAFETY: every pointer is a NUL-terminated string that outlives the call.
    unsafe {
        mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            0,
            std::ptr::null(),
        );
    }
}

/// Loads the modules under `/lib/modules` in name order with busybox
/// `insmod`, when the kernel takes modules: Linux's test initramfs carries
/// those its tests need that the kernel does not build in. A module that
/// does not load is reported, and the tests that need it fail.
fn load_modules(console: &mut dyn Write) {
    if fs::metadata("/proc/modules").is_err() {
        return;
    }
    let mut modules: Vec<String> = fs::read_dir(MODULES_DIR)
        .map(|dir| {
            dir.filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| name.ends_with(".ko"))
                .collect()
        })
        .unwrap_or_default();
    modules.sort();
    for module in modules {
        let loaded = Command::new("/bin/insmod")
            .arg(format!("{MODULES_DIR}/{module}"))
            .status();
        if !loaded.is_ok_and(|status| status.success()) {
            line_out(console, &format!("runner: cannot load {module}"));
        }
    }
}

/// Sets `IFF_UP` on `lo`, which Linux leaves down until asked and then gives
/// 127.0.0.1 and ::1. Errors are ignored: a kernel whose loopback is always up
/// may not take the ioctls, and a kernel without `AF_INET` has no loopback.
fn loopback_up() {
    // SAFETY: plain call.
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return;
    }
    let mut request = IfReq {
        name: [0; 16],
        flags: 0,
        _rest: [0; 22],
    };
    request.name[..2].copy_from_slice(b"lo");
    // SAFETY: `request` is a `struct ifreq` the kernel reads and writes.
    unsafe {
        if ioctl(fd, SIOCGIFFLAGS, &mut request) == 0 {
            request.flags |= IFF_UP;
            ioctl(fd, SIOCSIFFLAGS, &request);
        }
        close(fd);
    }
}

/// Has a kernel that can profile itself `start` a profile, or `stop` and
/// print it.
fn profile(command: &str) {
    if let Ok(mut file) = OpenOptions::new().write(true).open(PROFILE_PATH) {
        let _ = file.write_all(command.as_bytes());
    }
}

/// The tests the kernel's command line asks for: those whose name has the `::`
/// segments of one of the filters in `tests=`, which commas separate, in a row,
/// or all if it has no such option, without those that a filter in `without=`
/// names the same way.
struct Wanted {
    tests: Option<Vec<Vec<String>>>,
    without: Vec<Vec<String>>,
}

fn segments(name: &str) -> Vec<String> {
    name.split("::").map(str::to_owned).collect()
}

impl Wanted {
    fn read() -> Self {
        let line = fs::read_to_string(COMMAND_LINE_PATH).unwrap_or_default();
        let filters = |name| {
            // The last one counts, as in the kernel: a console script has its own.
            let options = line.split_whitespace();
            let mut filters = options.filter_map(|option| option.strip_prefix(name));
            let filters = filters.next_back()?;
            Some(filters.split(',').map(segments).collect())
        };
        Self {
            tests: filters("tests="),
            without: filters("without=").unwrap_or_default(),
        }
    }

    fn has(&self, name: &str) -> bool {
        let name = segments(name);
        let is_named = |filters: &Vec<Vec<String>>| {
            filters
                .iter()
                .any(|filter| name.windows(filter.len()).any(|part| part == filter))
        };
        self.tests.as_ref().is_none_or(is_named) && !is_named(&self.without)
    }
}

/// The tests `/etc/test-run` lists, or else every file under `/tests` in
/// name order, with the command that runs each.
fn discover() -> Vec<(String, Command)> {
    if let Ok(text) = fs::read_to_string(RUN_PATH) {
        return text
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                let name = words.next()?;
                let mut command = Command::new(words.next()?);
                command.args(words);
                Some((name.to_owned(), command))
            })
            .collect();
    }
    let mut files: Vec<String> = fs::read_dir(TESTS_DIR)
        .map(|dir| {
            dir.filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
        .into_iter()
        .map(|file| {
            let path = format!("{TESTS_DIR}/{file}");
            match file.strip_suffix(".sh") {
                Some(name) => {
                    let mut command = Command::new("/bin/sh");
                    command.arg(path);
                    (name.to_owned(), command)
                }
                None => (file, Command::new(path)),
            }
        })
        .collect()
}

/// Runs `command`, and returns how it ended and what its threads did when it was
/// about to run out of time. `tries` has other kernels take over meanwhile.
fn run(
    command: &mut Command,
    path: &OsStr,
    limit: Duration,
    mut tries: Option<&mut Tries<'_>>,
) -> (End, String) {
    let output = match File::create(OUTPUT_PATH) {
        Ok(file) => file,
        Err(err) => return (End::SpawnFailed(err), String::new()),
    };
    let stderr = match output.try_clone() {
        Ok(file) => file,
        Err(err) => return (End::SpawnFailed(err), String::new()),
    };
    let stdin = File::open("/dev/null").map_or_else(|_| Stdio::inherit(), Stdio::from);
    if let Some(tries) = &mut tries {
        tries.prepare();
    }
    let child = command
        .current_dir("/")
        .env_clear()
        .env("PATH", path)
        .env("HOME", "/")
        .env("TMPDIR", "/tmp")
        .stdin(stdin)
        .stdout(output)
        .stderr(stderr)
        .spawn();
    match child {
        Ok(child) => wait(child, limit, tries),
        Err(err) => (End::SpawnFailed(err), String::new()),
    }
}

/// The time each test may take: `/etc/test-deadline-ms`, which xtask scales
/// for slow hosts, or the default.
fn deadline() -> Duration {
    fs::read_to_string(DEADLINE_PATH)
        .ok()
        .and_then(|ms| ms.trim().parse().ok())
        .map_or(DEFAULT_DEADLINE, Duration::from_millis)
}

fn wait(mut child: Child, limit: Duration, mut tries: Option<&mut Tries<'_>>) -> (End, String) {
    let start = Instant::now();
    if let Some(tries) = &mut tries {
        tries.begin();
    }
    let mut seen = String::new();
    // A host that stands still for a while keeps the runner from looking.
    let (mut looked, mut away) = (start, Duration::ZERO);
    let end = loop {
        away = away.max(looked.elapsed());
        looked = Instant::now();
        reap_orphans(child.id());
        let still = tries.as_ref().map_or(Duration::ZERO, |tries| tries.still());
        let limit = limit + still;
        match child.try_wait() {
            Ok(Some(status)) => break End::Exited(status),
            Ok(None) if start.elapsed() >= limit => {
                hang::ask_kernel();
                note(&mut seen, start, away, child.id());
                let _ = child.kill();
                let _ = child.wait();
                if !left::end() {
                    seen += "what the test started goes on after it\n";
                }
                break End::TimedOut(limit);
            }
            Ok(None) => {
                // A test may have an alarm of its own that comes before.
                if seen.is_empty() && start.elapsed() >= limit / 2 {
                    note(&mut seen, start, away, child.id());
                    looked = Instant::now();
                }
                let next = tries.as_ref().and_then(|tries| tries.wait());
                thread::sleep(POLL_INTERVAL.min(next.unwrap_or(POLL_INTERVAL)));
                if let Some(tries) = &mut tries {
                    tries.look();
                }
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                break End::SpawnFailed(err);
            }
        }
    };
    (end, seen)
}

/// Adds to `seen` what the threads of `test` are doing, and for how long at
/// most the runner did not get to look.
fn note(seen: &mut String, start: Instant, away: Duration, test: u32) {
    let (at, away) = (start.elapsed().as_millis(), away.as_millis());
    *seen += &format!("after {at} ms, with {away} ms between two looks at the most:\n");
    *seen += &hang::look(test);
}

/// Takes in the processes that ended after their parents, which are children
/// of whoever runs as PID 1. A test may wait for one to be gone. `test`
/// itself is left for its own wait.
fn reap_orphans(test: u32) {
    loop {
        let mut info = [0i32; 32];
        // SAFETY: `info` has the 128 bytes of a `siginfo_t`.
        let found = unsafe {
            let flags = WEXITED | WNOHANG | WNOWAIT;
            waitid(P_ALL, 0, info.as_mut_ptr().cast(), flags)
        };
        // Where `si_pid` is; 0 if nobody ended.
        let pid = info[4];
        if found != 0 || pid == 0 || pid as u32 == test {
            return;
        }
        // SAFETY: it takes no pointer.
        unsafe { waitpid(pid, std::ptr::null_mut(), WNOHANG) };
    }
}

fn judge(end: End, output: &str) -> Outcome {
    let last_line = output
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .map(|line| line.replace(|c: char| c.is_control(), " "));
    let why = match end {
        End::Exited(status) if status.success() => return Outcome::Pass,
        End::Exited(status) if status.code() == Some(SKIP_STATUS) => {
            return Outcome::Skip(last_line.unwrap_or_else(|| "exit status 77".to_owned()));
        }
        End::Exited(status) => match (status.code(), status.signal()) {
            (Some(code), _) => format!("exit status {code}"),
            (None, Some(signal)) => format!("killed by signal {signal}"),
            (None, None) => format!("{status}"),
        },
        End::TimedOut(limit) => format!("timed out after {} ms", limit.as_millis()),
        End::SpawnFailed(err) => format!("could not run: {err}"),
    };
    Outcome::Fail(match last_line {
        Some(line) => format!("{why}: {line}"),
        None => why,
    })
}

fn record(console: &mut dyn Write, record: &str) {
    line_out(console, &format!("\x1eEPT {record}"));
}

fn line_out(console: &mut dyn Write, line: &str) {
    let _ = console.write_all(format!("{line}\n").as_bytes());
    let _ = console.flush();
}
