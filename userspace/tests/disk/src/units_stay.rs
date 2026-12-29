//! Has `epitaph-next-kernel start` have one kernel after another start under a
//! service manager and its units, typed into the shell of a session. A unit
//! whose program is traced cannot go on, so that one stops and starts again.
//! The kernel keeps a connection of it until the other end hears that it is
//! closed, with the programs of its control group, which are in the way as
//! well. Before that, one attempt after another fails, and each time all units
//! have to be there after it. A swap area on a disk that is encrypted with a
//! key of its own at each start stops before all others and is back after them,
//! with the service that makes the disk, while another one stays on.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, park, sleep};
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::net::{set_int, SOL_SOCKET};
use cases::packet::{attach, insn, RET_K, SO_DETACH_FILTER};
use cases::pty;
use cases::raw::{at, call, text, Sys};
use cases::sys;
use cases::trace::{ptrace, SEIZE};
use cases::unix::send_files;
use cases::{emulated, fail};
use disk::next::{say, Next, BOOT};
use disk::stay::{disk, make};

/// How many kernels they go on under.
const KERNELS: u32 = 4;
const MANAGER: &str = "/etc/kexec-manager";
const TOOLS: [&str; 3] = ["systemctl", "journalctl", "epitaph-next-kernel"];
/// The units of an image, each after a line with its name.
const UNITS: &str = "/etc/kexec-units";
const DIRECTORY: &str = "/etc/systemd/system";
/// How often the two jobs ran, a line each time.
const RUNS: &str = "/run/runs";
/// There as long as the second job works.
const WORK: &str = "/run/work";
/// Has the port of the test once it takes connections.
const PORT: &str = "/run/port";
/// There once the job that ends by itself has its tracer.
const AT_WORK: &str = "/run/at-work";
const NEXT: &str = "epitaph-next-kernel";
/// What the last change said.
const TOLD: &str = "/run/epitaph/next-kernel.log";
/// Has a line for all that is in the way.
const SURVEY: &str = "/sys/kernel/epitaph_handover";
/// There until the change of a kernel has its first reload, which never ends
/// then.
const HOLD: &str = "/run/hold";
/// There once that has begun.
const HELD: &str = "/run/held";
/// There until a swap area cannot be switched off.
const STUCK: &str = "/run/stuck";
/// The file of the swap unit that goes on, and the link that this names.
const AREA: [&str; 2] = ["/swapfile", "/area"];
/// The encrypted disk of the other one, and the link that this names.
const CRYPT: [&str; 2] = ["/dev/mapper/crypt", "/crypt"];
const CRYPTSETUP: &str = "/nix/profile/disk/cryptsetup";
const DMSETUP: &str = "/nix/profile/disk/dmsetup";
const MKSWAP: &str = "/nix/profile/disk/mkswap";
/// Another one, whose swap area no unit has.
const OTHER_AREA: &str = "/dev/mapper/other";
/// Stands before `systemctl` for what the files above tell.
const SYSTEMCTL: &str = "#!/bin/sh
if [ \"$*\" = 'stop -- crypt.swap' ] && rm /run/stuck 2>/dev/null; then
    exit 1
fi
if [ \"$1\" = daemon-reload ] && rm /run/hold 2>/dev/null; then
    touch /run/held
    exec sleep 1000
fi
exec /real/systemctl \"$@\"
";
/// The control group of a session as somebody has who logs in.
const SESSION: &str = "/sys/fs/cgroup/user.slice/user-0.slice/session-1.scope";
/// The system whose units run, as NixOS has it.
const SYSTEM: &str = "/run/current-system";
/// There once the machine is to restart by itself.
const LAST: &str = "/run/last";
const LIST: &str = "/run/epitaph/next-kernel";
const SIGKILL: u64 = 9;

/// The units of this test, with what each has beside its name.
const OWN: [(&str, &str); 18] = [
    ("stays.service", "[Service]\nExecStart=/libexec/units_stay stay\n"),
    // It takes longer to start than a stop may take by default.
    (
        "traced.service",
        "[Service]\nType=notify\nIPAddressDeny=192.0.2.0/24\nExecStart=/libexec/units_stay trace\nExecStop=sh -c 'rm -f /run/work; sleep 0.5'\n",
    ),
    (
        "along.service",
        "[Unit]\nBindsTo=traced.service\nAfter=traced.service\n\
         [Service]\nExecStart=/libexec/units_stay stay\n",
    ),
    (
        "with.target",
        "[Unit]\nRequires=traced.service\nAfter=traced.service\nWants=once.service\n",
    ),
    (
        "once.service",
        "[Service]\nType=oneshot\nExecStart=sh -c 'echo once >> /run/runs'\n",
    ),
    // It ends while the unit above is away.
    (
        "ends.service",
        "[Service]\nExecStart=sh -c 'echo ends >> /run/runs; while [ -e /run/work ]; do sleep 0.1; done'\n",
    ),
    (
        "job.service",
        "[Service]\nType=oneshot\nExecStart=/libexec/units_stay job\n",
    ),
    // Whoever stops this one has it back at once.
    (
        "again.service",
        "[Service]\nType=notify\nExecStart=/libexec/units_stay trace at-once\n",
    ),
    ("holder.target", "[Unit]\nUpholds=again.service\n"),
    (
        "beats.service",
        "[Service]\nType=notify\nWatchdogSec=1\nExecStart=/libexec/units_stay beat\n",
    ),
    // Only the kernel with this number has the word.
    (
        "word@.service",
        "[Unit]\nConditionKernelCommandLine=kexec.number=%i\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=true\n",
    ),
    // The manager keeps its network for as long as it runs.
    (
        "apart.service",
        "[Service]\nPrivateNetwork=yes\nExecStart=/libexec/units_stay stay\n",
    ),
    // The manager keeps a socket in its network for it too.
    (
        "keeps.service",
        "[Service]\nType=notify\nPrivateNetwork=yes\nFileDescriptorStoreMax=1\n\
         ExecStart=/libexec/units_stay store\n",
    ),
    // It has a tracer, and ends by itself.
    (
        "short.service",
        "[Service]\nType=oneshot\nExecStart=/libexec/units_stay job short\n",
    ),
    ("area.swap", "[Swap]\nWhat=/area\n"),
    // As NixOS has it with `randomEncryption`.
    (
        "encrypts.service",
        "[Service]\nType=oneshot\nRemainAfterExit=yes\n\
         ExecStart=/libexec/units_stay encrypt\n\
         ExecStop=/nix/profile/disk/cryptsetup close crypt\n",
    ),
    (
        "crypt.swap",
        "[Unit]\nWants=encrypts.service\nAfter=encrypts.service\n[Swap]\nWhat=/crypt\n",
    ),
    // It stops if the machine restarts in order, and says so on the console
    // after a while, in which nothing may turn the machine off.
    (
        "order.service",
        "[Unit]\nDescription=Order\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=true\n\
         ExecStop=sh -c '[ ! -e /run/last ] || { sleep 0.5; echo \"kexec: units stopped in order before the trial ended\" > /dev/console; }'\n",
    ),
];
/// Those that go on under each kernel.
const STAY: [&str; 6] = [
    "stays.service",
    "beats.service",
    "order.service",
    "apart.service",
    "keeps.service",
    "area.swap",
];
/// Those that are active the whole time, but for what a start of the next
/// kernel stops meanwhile.
const ACTIVE: [&str; 11] = [
    STAY[0],
    STAY[1],
    STAY[2],
    STAY[3],
    STAY[4],
    STAY[5],
    "traced.service",
    "along.service",
    "with.target",
    "encrypts.service",
    "crypt.swap",
];

/// How many seconds the last kernel gives for somebody to confirm it. The
/// manager restarts the machine once a third of them is left, and the test looks
/// at that kernel before.
fn trial() -> u32 {
    if emulated() {
        36
    } else {
        24
    }
}

/// How long a unit may take to stop, unless it says so itself.
fn stop_limit() -> Duration {
    Duration::from_secs(if emulated() { 2 } else { 1 })
}

fn main() -> ! {
    let mut words = std::env::args().skip(1);
    match words.next().as_deref() {
        None => become_manager(),
        Some("stay") => stay(),
        Some("beat") => beat(),
        Some("store") => {
            let manager = std::env::var_os("NOTIFY_SOCKET").expect("a manager");
            let [own, stored] = [
                must(UnixDatagram::unbound(), "a socket"),
                must(UnixDatagram::unbound(), "a socket"),
            ];
            must(own.connect(manager), "connecting to the manager");
            send_files(&own.into(), b"FDSTORE=1", &[&stored.into()]);
            tell_manager(b"READY=1");
            stay()
        }
        Some("join") => {
            let own = std::process::id().to_string();
            must(fs::write(format!("{SESSION}/cgroup.procs"), own), SESSION);
            trace_a_child();
            stay()
        }
        Some("encrypt") => {
            encrypt(0, "crypt");
            std::process::exit(0)
        }
        Some("trace") => trace(words.next().is_some()),
        Some("job") => {
            trace_a_child();
            if words.next().is_none() {
                stay();
            }
            must(fs::write(AT_WORK, ""), AT_WORK);
            // The look of a change has to come meanwhile.
            sleep(stop_limit() + Duration::from_secs(1));
            std::process::exit(0)
        }
        Some("test") => test(),
        Some(word) => fail(format!("no such word: {word}")),
    }
}

/// Goes on as the service manager, which has this program run the test.
fn become_manager() -> ! {
    make(DIRECTORY);
    let text = must(fs::read_to_string(UNITS), "reading the units");
    let units = text.split("== ").skip(1);
    let units = units.map(|unit| unit.split_once('\n').expect("a unit has a name"));
    // It is still at work when the machine restarts by itself. A job that a
    // signal ends has failed otherwise, and that would turn the machine off
    // before the other units have stopped.
    let test = "[Unit]\nRequires=basic.target\nAfter=basic.target\nFailureAction=poweroff-force\n\
                [Service]\nType=oneshot\nSuccessExitStatus=SIGTERM\n\
                ExecStart=/libexec/units_stay test\n";
    let others = [
        ("default.target", "[Unit]\nWants=test.service\n"),
        ("test.service", test),
    ];
    for (name, text) in units.chain(OWN).chain(others) {
        must(fs::write(Path::new(DIRECTORY).join(name), text), "a unit");
    }
    make_area(AREA[0]);
    for [area, link] in [AREA, CRYPT] {
        must(symlink(area, link), link);
    }
    let limit = stop_limit().as_secs();
    let limits = format!("[Manager]\nDefaultTimeoutStopSec={limit}s\n");
    must(
        fs::write("/etc/systemd/system.conf", limits),
        "the settings",
    );
    let mode = Permissions::from_mode(0o755);
    must(fs::set_permissions(MANAGER, mode), "making it executable");
    for tool in TOOLS {
        let _ = fs::remove_file(format!("/bin/{tool}"));
        must(symlink(MANAGER, format!("/bin/{tool}")), "linking a tool");
    }
    make("/real");
    must(symlink(MANAGER, "/real/systemctl"), "linking a tool");
    let wrapper = "/bin/systemctl";
    must(fs::remove_file(wrapper), wrapper);
    must(fs::write(wrapper, SYSTEMCTL), wrapper);
    let mode = Permissions::from_mode(0o755);
    must(fs::set_permissions(wrapper, mode), wrapper);
    let why = Command::new(MANAGER).arg0("/init").exec();
    fail(format!("the manager does not start: {why}"));
}

/// Makes a swap file at `path`, as `mkswap` does.
fn make_area(path: &str) {
    const PAGE: usize = 4096;
    const PAGES: usize = 256;
    let mut file = vec![0; PAGES * PAGE];
    // The version and the last page.
    file[1024..1028].copy_from_slice(&1_u32.to_ne_bytes());
    file[1028..1032].copy_from_slice(&(PAGES as u32 - 1).to_ne_bytes());
    file[PAGE - 10..PAGE].copy_from_slice(b"SWAPSPACE2");
    must(fs::write(path, file), path);
    let mode = Permissions::from_mode(0o600);
    must(fs::set_permissions(path, mode), path);
    let file = must(File::open(path), path);
    must(file.sync_all(), path);
}

/// The files of the swap areas that are on.
fn areas() -> Vec<String> {
    let table = must(fs::read_to_string("/proc/swaps"), "/proc/swaps");
    let paths = table.lines().skip(1);
    let paths = paths.filter_map(|line| line.split_whitespace().next());
    paths.map(str::to_owned).collect()
}

/// Whether both swap areas are on, in the order in which they came first.
fn has_areas() {
    let both = vec![AREA[0].to_owned(), node(CRYPT[0])];
    expect(areas(), both, "the swap areas");
}

/// What `path` leads to.
fn node(path: &str) -> String {
    let node = must(fs::canonicalize(path), path);
    node.display().to_string()
}

/// Makes the encrypted disk `name` on the disk number `at` with a key that
/// nobody knows, and an area there.
fn encrypt(at: usize, name: &str) {
    let below = disk(at);
    let open = ["open", "--type", "plain", "--cipher", "aes-xts-plain64"];
    let key = ["--key-size", "512", "--key-file", "/dev/urandom"];
    done(CRYPTSETUP, &[&open[..], &key, &[&below, name]].concat());
    done(MKSWAP, &[&format!("/dev/mapper/{name}")]);
}

/// What tells the key of the encrypted disk from the next.
fn key() -> String {
    done(DMSETUP, &["table", "--showkeys", "crypt"])
}

/// What `program` prints, which has to work.
fn done(program: &str, arguments: &[&str]) -> String {
    let done = run(program, arguments);
    let why = String::from_utf8_lossy(&done.stderr);
    let what = format!("{program} {arguments:?}: {why}");
    expect(done.status.success(), true, &what);
    String::from_utf8_lossy(&done.stdout).into_owned()
}

fn stay() -> ! {
    loop {
        park();
    }
}

/// Has a tracer, which no kernel hands over.
fn trace_a_child() {
    // SAFETY: the program has one thread.
    let child = match unsafe { sys::fork() } {
        0 => stay(),
        child => child,
    };
    must(ptrace(SEIZE, child, 0, 0), "PTRACE_SEIZE");
}

fn trace(is_ready: bool) -> ! {
    trace_a_child();
    if !is_ready && Path::new(LIST).exists() {
        sleep(2 * stop_limit());
    }
    let port = fs::read_to_string(PORT).ok().filter(|_| !is_ready);
    let _connection = port.map(|port| {
        let port: u16 = must(port.parse(), PORT);
        must(TcpStream::connect(("127.0.0.1", port)), "connecting")
    });
    tell_manager(b"READY=1");
    stay()
}

/// Is the other end of the connections. It hears of the end of one only once
/// the kernel has had that without a program for a second.
fn hear_late(listener: &TcpListener) -> ! {
    must(listener.set_nonblocking(true), "a listener");
    let mut connections = Vec::new();
    loop {
        if let Ok((connection, _)) = listener.accept() {
            let nothing = [insn(RET_K, 0, 0, 0)];
            must(attach(&connection, &nothing), "SO_ATTACH_FILTER");
            connections.push(connection);
        }
        let survey = must(fs::read_to_string(SURVEY), SURVEY);
        if survey.contains(", of no program, ") {
            sleep(Duration::from_secs(1));
            for connection in &connections {
                // Those from before have none.
                let _ = set_int(connection, SOL_SOCKET, SO_DETACH_FILTER, 0);
            }
        }
        sleep(Duration::from_millis(100));
    }
}

fn tell_manager(what: &[u8]) {
    let manager = std::env::var_os("NOTIFY_SOCKET").expect("a manager");
    let socket = must(UnixDatagram::unbound(), "a socket");
    must(socket.send_to(what, manager), "telling the manager");
}

/// Says ten times a second that it is alive.
fn beat() -> ! {
    tell_manager(b"READY=1");
    loop {
        tell_manager(b"WATCHDOG=1");
        sleep(Duration::from_millis(100));
    }
}

fn test() -> ! {
    // What a service prints goes to the journal, but the host reads the
    // console.
    let console = must(
        OpenOptions::new().write(true).open("/dev/console"),
        "/dev/console",
    );
    for own in [1, 2] {
        must(
            call(Sys::dup3, [console.as_raw_fd() as u64, own, 0]),
            "dup3",
        );
    }
    let next = Next::on_disk();
    must(fs::write(RUNS, ""), RUNS);
    must(fs::write(WORK, ""), WORK);
    install(&next, 1);
    systemctl(&["start", "with.target"]);
    let others = ["along.service", "crypt.swap"];
    systemctl(&[&["start"], &STAY[..], &others].concat());
    has_areas();
    let first = Seen::now();
    first.is_whole();
    let has_stored = first.0["keeps.service"].contains("NFileDescriptorStore=1\n");
    expect(has_stored, true, "whether the manager keeps a socket");
    let (looked, why, can_start) = look();
    for line in [
        "Stops and starts again: traced.service",
        "Stops and starts again: crypt.swap",
        "Stops and starts again: encrypts.service",
        "Does so along with them: along.service",
        "Does so along with them: with.target",
        "Goes on: stays.service",
        "Goes on: apart.service",
        "Goes on: keeps.service",
        "Goes on: test.service",
    ] {
        let has = looked.lines().any(|own| own == line);
        expect(has, true, &format!("the line {line:?} in {looked}"));
    }
    expect(can_start, true, &format!("whether it can start: {why}"));
    let is_named = looked.contains("area.swap") || looked.contains(AREA[0]);
    expect(is_named, false, "whether the other area is in the way");

    let shell = Shell::in_session();
    is_refused(&shell, &next, &first);
    swap_stays_on(&shell, &first);
    never_ends(&first);
    is_killed_early(&first);

    let listener = must(TcpListener::bind("127.0.0.1:0"), "a listener");
    let port = must(listener.local_addr(), "its address").port();
    must(fs::write(PORT, port.to_string()), PORT);
    thread::spawn(move || hear_late(&listener));
    systemctl(&["restart", "traced.service", "along.service", "with.target"]);
    // The target has started what it wants once more.
    must(fs::write(RUNS, ""), RUNS);
    let mut last = Seen::now();
    last.is_whole();
    last.goes_on_from(&first);
    let pause = &*Box::leak(Box::<AtomicU64>::default());
    thread::spawn(|| watch(pause));
    let mut has_waited = false;
    for number in 1..=KERNELS {
        install(&next, number);
        must(fs::write(WORK, ""), WORK);
        systemctl(&["start", "ends.service"]);
        let word = format!("word@{number}.service");
        systemctl(&["start", &word]);
        expect(
            is_active(&word),
            false,
            "whether it has the next one's word",
        );
        let old = (notes(), key());
        pause.store(0, Ordering::Relaxed);
        match number {
            1 => is_killed_late(),
            _ => {
                if number == KERNELS {
                    is_out_of_tries(&shell);
                }
                let _ = fs::remove_file(AT_WORK);
                systemctl(&["start", "--no-block", "short.service"]);
                until("a job is at work", || Path::new(AT_WORK).exists());
                let told = starts(&shell);
                let most = Duration::from_micros(pause.load(Ordering::Relaxed));
                is_pause(&told, most);
                has_waited |= told.contains("Waiting for connections that all programs closed:");
                let is_there = told.contains("short.service: it is in the middle of its work");
                expect(
                    is_there,
                    true,
                    &format!("whether it waits for a job: {told}"),
                );
            }
        }
        expect(notes() != old.0, true, "whether another kernel runs");
        expect(key() != old.1, true, "whether the disk has another key");
        systemctl(&["start", &word]);
        expect(is_active(&word), true, "whether it has the word of its own");
        let seen = Seen::now();
        seen.is_whole();
        seen.goes_on_from(&last);
        for name in &ACTIVE[STAY.len()..] {
            let is_new = seen.0[*name] != last.0[*name];
            expect(is_new, true, &format!("whether {name} started again"));
        }
        has_areas();
        let runs = must(fs::read_to_string(RUNS), RUNS);
        let ends = runs.lines().filter(|line| *line == "ends").count() as u32;
        let once = runs.lines().filter(|line| *line == "once").count();
        expect((once, ends), (0, number), "how often the jobs ran");
        expect(Path::new(LIST).exists(), false, "whether there is a list");
        last = seen;
        say(&format!("the units go on under kernel {number}"));
    }
    expect(has_waited, true, "whether it waited for a connection once");
    say(&format!("units went on under {KERNELS} kernels"));

    // Nobody confirms this one, so the machine restarts by itself.
    next.install_with(KERNELS + 1, &format!("epitaph.trial={}", trial()));
    starts(&shell);
    let (_, why, can_start) = look();
    let is_told = why.contains("nobody has confirmed that the running kernel works");
    expect(
        (is_told, can_start),
        (true, false),
        &format!("a trial: {why}"),
    );
    fails(&shell, "a trial", &["nobody has confirmed"]);
    Seen::now().goes_on_from(&last);
    must(fs::write(LAST, ""), LAST);
    stay()
}

fn install(next: &Next, number: u32) {
    // The second to last one gives up the first starts of the next.
    let refuses = match number + 1 == KERNELS {
        true => "epitaph.handover=refuses:3",
        false => "",
    };
    next.install_with(number, &format!("kexec.number={number} {refuses}"));
}

/// What tells one kernel from the other build.
fn notes() -> Vec<u8> {
    must(fs::read("/sys/kernel/notes"), "the notes of the kernel")
}

/// Notes the longest time in which it stood still in `most`, in microseconds.
fn watch(most: &AtomicU64) -> ! {
    let mut last = Instant::now();
    loop {
        sleep(Duration::from_millis(1));
        let now = Instant::now();
        most.fetch_max((now - last).as_micros() as u64, Ordering::Relaxed);
        last = now;
    }
}

/// What the tool says of the pause is what a program saw, for which it stood
/// still for `most`.
fn is_pause(told: &str, most: Duration) {
    let line = told
        .lines()
        .find_map(|line| line.strip_prefix("Programs stood still for "));
    let seconds = line.and_then(|line| line.strip_suffix(" s.")?.parse::<f64>().ok());
    let Some(seconds) = seconds else {
        fail(format!(
            "it does not say for how long programs stood still: {told}"
        ));
    };
    let most = most.as_secs_f64();
    let is_near = seconds > 0.0 && (seconds - most).abs() < 0.05 + most / 2.0;
    let what = format!("whether {seconds} s are near the {most} s of a program");
    expect(is_near, true, &what);
    let away = |unit: &str| told.contains(&format!("{unit} was away for "));
    let units = [away("traced.service"), away("stays.service")];
    expect(units, [true, false], &format!("who was away: {told}"));
}

/// A shell on a terminal of its own, in the session.
struct Shell {
    master: i32,
    child: Child,
}

impl Shell {
    fn in_session() -> Self {
        make(SESSION);
        let (master, terminal) = pty::pair();
        let to = |fd: i32| {
            // SAFETY: the descriptor is open, and each has a copy.
            Stdio::from(unsafe {
                File::from_raw_fd(must(call(Sys::fcntl, [fd as u64, 0, 3]), "F_DUPFD") as i32)
            })
        };
        let mut command = Command::new("sh");
        command
            .stdin(to(terminal))
            .stdout(to(terminal))
            .stderr(to(terminal));
        // SAFETY: it makes nothing but system calls.
        unsafe {
            command.pre_exec(|| {
                let done = call(Sys::setsid, [0; 3]).and(pty::set(0, pty::TIOCSCTTY, 0));
                done.map(drop).map_err(std::io::Error::from_raw_os_error)
            })
        };
        let child = must(command.spawn(), "a shell");
        pty::close(terminal);
        let own = child.id().to_string();
        must(fs::write(format!("{SESSION}/cgroup.procs"), own), SESSION);
        Self { master, child }
    }

    /// Types `line`, and gives what it prints and its exit status.
    fn types(&self, line: &str) -> (String, i32) {
        // The terminal echoes this one, but not with the numbers in it.
        let line = format!("{line}; echo \"= $? $$ =\"\n");
        must(pty::write(self.master, line.as_bytes()), "typing");
        let mut told = String::new();
        loop {
            told += &String::from_utf8_lossy(&must(pty::read(self.master), "what it prints"));
            let end = told.lines().find_map(|line| {
                let (status, pid) = line
                    .strip_prefix("= ")?
                    .strip_suffix(" =")?
                    .split_once(' ')?;
                Some((status.parse::<i32>().ok()?, pid.parse::<u32>().ok()?))
            });
            if let Some((status, pid)) = end {
                expect(pid, self.child.id(), "the shell");
                return (told.replace('\r', ""), status);
            }
        }
    }
}

/// Types the start of the next kernel, which works, and gives what it prints.
fn starts(shell: &Shell) -> String {
    let (told, status) = shell.types(&format!("{NEXT} start"));
    expect(status, 0, &format!("the status of a start: {told}"));
    for line in [
        "Loaded the kernel of the boot entry next.conf.",
        "The machine runs ",
    ] {
        let is_there = told.contains(line);
        expect(is_there, true, &format!("whether it says {line:?}: {told}"));
    }
    told
}

/// What tells one start of each unit from the next.
#[derive(Debug, PartialEq, Eq)]
struct Seen(BTreeMap<&'static str, String>);

impl Seen {
    fn now() -> Self {
        Self(ACTIVE.into_iter().map(|name| (name, seen(name))).collect())
    }

    /// Those are what they were at `before` that no change stops.
    fn goes_on_from(&self, before: &Self) {
        for name in STAY {
            expect(&self.0[name], &before.0[name], "who stays");
        }
    }

    fn is_whole(&self) {
        for (name, seen) in &self.0 {
            let is_active = seen.contains("ActiveState=active\n");
            expect(
                is_active,
                true,
                &format!("whether {name} is active: {seen}"),
            );
        }
    }
}

fn seen(name: &str) -> String {
    let properties = "ActiveState,MainPID,InvocationID,ActiveEnterTimestampMonotonic,\
                      NFileDescriptorStore";
    systemctl(&["show", "--property", properties, name])
}

fn is_active(name: &str) -> bool {
    seen(name).contains("ActiveState=active\n")
}

/// Waits until `is_so`, with `what` it waits for.
fn until(what: &str, is_so: impl Fn() -> bool) {
    let start = Instant::now();
    while !is_so() {
        let is_late = start.elapsed() > Duration::from_secs(40);
        expect(
            is_late,
            false,
            &format!("whether it takes long until {what}"),
        );
        sleep(Duration::from_millis(50));
    }
}

/// Nothing stops while anything stands in the way that a look finds. All of it
/// is told at once, by the look and by the start.
fn is_refused(shell: &Shell, next: &Next, before: &Seen) {
    next.install_with(1, "epitaph.system=/system-of-the-entry");
    must(symlink("/system-of-the-units", SYSTEM), SYSTEM);
    let kernel = format!("{BOOT}/kernel");
    must(fs::rename(&kernel, "/kernel"), "taking the kernel away");
    systemctl(&["start", "--no-block", "job.service"]);
    encrypt(1, "other");
    let node = node(OTHER_AREA);
    let other = text(OTHER_AREA);
    must(call(Sys::swapon, [at(&other), 0]), "swapon");
    let own = must(std::env::current_exe(), "the path of this program");
    let mut joined = Command::new(own);
    let mut joined = must(joined.arg("join").process_group(0).spawn(), "a program");
    // The job is one that ends by itself, but it does not in time.
    let whys = [
        "session-1.scope: nothing starts a scope again",
        "job.service: it is in the middle of its work",
        "next.conf starts /system-of-the-entry, and the units that run are of /system-of-the-units",
        "Cannot open /boot/kernel",
        "it is traced",
        &format!("{node} is a swap area that is on a disk that is made of others"),
        &format!("disks: {} is made of ", node.trim_start_matches("/dev/")),
    ];
    // The tracers are there only after a while, that of the session and that of
    // the job, which is a copy of the manager before.
    let start = Instant::now();
    let looked = loop {
        let looked = look().1;
        let missing = whys.iter().find(|why| !looked.contains(**why));
        if missing.is_none() && looked.matches("it is traced").count() == 2 {
            break looked;
        }
        if start.elapsed() > Duration::from_secs(20) {
            let missing = missing.unwrap_or(&"both tracers");
            fail(format!("a look does not find {missing:?}: {looked}"));
        }
        sleep(Duration::from_millis(50));
    };
    let can_start = look().2;
    expect(can_start, false, "whether it can start");
    let told = fails(shell, "all at once", &whys);
    expect(
        told.contains(&looked),
        true,
        &format!("whether {told} has all of {looked}"),
    );
    expect(
        &Seen::now(),
        before,
        "the units after a start with all at once",
    );
    let group = -(joined.id() as i64);
    must(call(Sys::kill, [group as u64, SIGKILL]), "kill");
    must(joined.wait(), "wait");
    must(call(Sys::swapoff, [at(&other)]), "swapoff");
    done(CRYPTSETUP, &["close", "other"]);
    must(fs::remove_file(SYSTEM), SYSTEM);
    must(fs::rename("/kernel", &kernel), "bringing it back");

    // One alone, which it waits for.
    fails(
        shell,
        "a job at work",
        &["job.service: it is in the middle of its work"],
    );
    expect(&Seen::now(), before, "the units after a job");
    let _ = run("systemctl", &["stop", "job.service"]);

    // Only the kernel knows what is wrong with this one, and its log says so.
    must(fs::write(&kernel, [7; 5000]), &kernel);
    // The manager starts no other unit so often in ten seconds.
    for _ in 0..7 {
        fails(
            shell,
            "a file that is no kernel",
            &["Exec format error", "kernel ELF has invalid magic"],
        );
    }
    let mode = must(fs::metadata(TOLD), TOLD).permissions().mode();
    expect(mode & 0o777, 0o600, "who reads what is in the way");
    expect(
        &Seen::now(),
        before,
        "the units after a file that is no kernel",
    );
    install(next, 1);
    say("nothing stopped where something was in the way");
}

/// A swap area may have more in it than there is memory for. Nothing else stops
/// before that one is off.
fn swap_stays_on(shell: &Shell, before: &Seen) {
    must(fs::write(STUCK, ""), STUCK);
    let whys = ["these swap areas are not off", "  crypt.swap\n"];
    let told = fails(shell, "swap that stays on", &whys);
    let is_first = told.contains("Stopping crypt.swap:") && !told.contains("traced.service");
    expect(
        is_first,
        true,
        &format!("whether nothing else stops: {told}"),
    );
    expect(&Seen::now(), before, "the units after swap that stays on");
    has_areas();
    say("nothing stopped where swap stayed on");
}

/// A start fails, and says each of `whys`.
fn fails(shell: &Shell, what: &str, whys: &[&str]) -> String {
    let (told, status) = shell.types(&format!("{NEXT} start"));
    expect(
        status,
        1,
        &format!("the status of a start with {what}: {told}"),
    );
    for why in whys {
        let is_there = told.contains(why);
        expect(is_there, true, &format!("whether it says {why:?}: {told}"));
    }
    is_over();
    told
}

/// Nothing is left of an attempt.
fn is_over() {
    expect(Path::new(LIST).exists(), false, "whether there is a list");
    let loaded = "/sys/kernel/kexec_loaded";
    let loaded = must(fs::read_to_string(loaded), loaded);
    expect(loaded.trim(), "0", "whether a kernel is loaded");
}

/// The kernel gives up its first three starts, and the tool has four tries. It
/// stops units in one of them. A connection that all programs closed right before
/// a start may cost one more, so the next attempt has to have some to spare.
fn is_out_of_tries(shell: &Shell) {
    let whys = [
        "the next kernel does not start",
        "they rested for",
        "was away for",
    ];
    fails(shell, "a kernel that gives up", &whys);
    Seen::now().is_whole();
}

/// Kills what changes the kernel, and waits until the unit is over.
fn kill_it() {
    let main = systemctl(&["show", "--property", "MainPID", "--value", NEXT]);
    let main: u64 = must(main.trim().parse(), "the process of the unit");
    must(call(Sys::kill, [main, SIGKILL]), "kill");
    until("the unit has failed", || {
        seen(NEXT).contains("ActiveState=failed\n")
    });
    is_over();
}

/// It dies between a stop and the start after that, which takes longer than a
/// stop may take by default.
fn is_killed_early(before: &Seen) {
    systemctl(&["start", "--no-block", NEXT]);
    until("a unit has stopped", || {
        seen("along.service").contains("ActiveState=inactive\n")
    });
    kill_it();
    let seen = Seen::now();
    seen.is_whole();
    seen.goes_on_from(before);
    say("the units are there after a change that was killed");
}

/// It dies under the next kernel, before the manager has heard of that one.
fn is_killed_late() {
    must(fs::write(HOLD, ""), HOLD);
    systemctl(&["start", "--no-block", NEXT]);
    until("the next kernel runs", || {
        let ended = run("systemctl", &["is-failed", NEXT]).status.success();
        let told = fs::read_to_string(TOLD).unwrap_or_default();
        expect(ended, false, &format!("whether it failed: {told}"));
        Path::new(HELD).exists()
    });
    kill_it();
    say("the units are there after a change that was killed under the next kernel");
}

/// One unit starts again each time that it is stopped.
fn never_ends(before: &Seen) {
    systemctl(&["start", "holder.target"]);
    until("it has started", || is_active("again.service"));
    let done = run(NEXT, &["start"]);
    let told = String::from_utf8_lossy(&done.stdout).into_owned();
    // Where it comes only after the last look, the kernel is the one to find it.
    let is_told = told.contains("these started again")
        || told.contains("the next kernel does not start") && told.contains("it is traced");
    let status = done.status.code();
    expect((is_told, status), (true, Some(1)), &told);
    is_over();
    let seen = Seen::now();
    seen.is_whole();
    seen.goes_on_from(before);
    systemctl(&["stop", "holder.target", "again.service"]);
    say("the units are there after a change that never ended");
}

/// What it says, what is wrong, and whether another kernel can start.
fn look() -> (String, String, bool) {
    let done = run(NEXT, &[]);
    let [out, err] =
        [done.stdout, done.stderr].map(|text| String::from_utf8_lossy(&text).into_owned());
    (out, err, done.status.success())
}

fn run(program: &str, arguments: &[&str]) -> Output {
    must(Command::new(program).args(arguments).output(), program)
}

fn systemctl(arguments: &[&str]) -> String {
    let done = run("systemctl", arguments);
    if !done.status.success() {
        let why = String::from_utf8_lossy(&done.stderr);
        let told = run("journalctl", &["-n", "60", "-o", "cat"]);
        let told = String::from_utf8_lossy(&told.stdout).into_owned();
        fail(format!("systemctl {arguments:?} failed: {why}\n{told}"));
    }
    String::from_utf8_lossy(&done.stdout).into_owned()
}
