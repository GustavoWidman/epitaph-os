//! Programs that serve for as long as a test runs, and what asks them. Each has
//! its output in a file of `/run`, whose end a test that fails shows.

use std::fs::{self, File};
use std::os::unix::fs::chown;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread::{park, sleep};
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::must;
use cases::networks::Machine;

use crate::next::{self, say, Next};
use crate::stay::{make, mount, NODEV, NOEXEC, NOSUID, RDONLY, REMOUNT};

/// How long anything may take that they do.
pub const PATIENCE: Duration = Duration::from_secs(60);
const LOGS: &str = "/run";
/// How many kernels databases go on under.
const KERNELS: u32 = 6;
/// Where the programs of databases are.
const DATABASES: [&str; 2] = ["/nix/profile/databases", "/nix/profile/mariadb"];
/// Who runs them, as no server of databases runs as root.
const USER: u32 = 70;
const SURVEY: &str = "/sys/kernel/epitaph_handover";

/// Mounts what databases need, and gives them a user and `directory`.
pub fn prepare(directory: &str) {
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare, "");
    for directory in ["/run", "/tmp", "/dev/shm"] {
        make(directory);
        mount("run", directory, "tmpfs", NOSUID | NODEV, "mode=1777");
    }
    Machine::of(std::process::id() as i32).raise("lo");
    let users = "root:x:0:0::/:/bin/sh\ndatabase:x:70:70::/:/bin/sh\n";
    must(fs::write("/etc/passwd", users), "/etc/passwd");
    make(directory);
    must(chown(directory, Some(USER), Some(USER)), directory);
}

/// The program `name` of a database as its user in `directory`. A link in
/// another directory than its own would send it looking for its files there.
pub fn database(name: &str, directory: &str) -> Command {
    let links = DATABASES.map(|programs| format!("{programs}/{name}"));
    let path: Option<PathBuf> = links.iter().find_map(|link| fs::canonicalize(link).ok());
    let path = path.unwrap_or_else(|| fail(format!("the disk has no {name}")));
    let mut command = Command::new(path);
    command.uid(USER).gid(USER).current_dir(directory);
    command.env("HOME", directory).env("PATH", "/bin");
    command
}

/// Starts one kernel after another, and has `look` see under each whether
/// `what` goes on.
pub fn under_kernels(what: &str, mut look: impl FnMut()) {
    let next = Next::on_disk();
    look();
    for number in 1..=KERNELS {
        let options = match number {
            KERNELS => "epitaph.handover=tight",
            _ => "",
        };
        next.load_with(number, options);
        let started = next::reboot();
        if started != Ok(0) {
            let survey = must(fs::read_to_string(SURVEY), SURVEY);
            fail(format!(
                "kernel {number} does not start: {started:?}\n{survey}"
            ));
        }
        next::look_at_count(number);
        look();
        say(&format!("{what} goes on under kernel {number}"));
    }
}

/// Says `last`, once the root has all that was written.
pub fn finish(last: &str) -> ! {
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(last);
    loop {
        park();
    }
}

/// How many rings of `io_uring` the program `child` has a descriptor of.
pub fn rings_of(child: &Child) -> usize {
    let path = format!("/proc/{}/fd", child.id());
    let files = must(fs::read_dir(&path), &path).flatten();
    let targets = files.filter_map(|file| fs::read_link(file.path()).ok());
    let rings = targets.filter(|target| target.as_os_str() == "anon_inode:[io_uring]");
    rings.count()
}

/// Starts `command` as the one with `name`.
pub fn start(name: &str, command: &mut Command) -> Child {
    let log = format!("{LOGS}/{name}.log");
    let file = || must(File::options().create(true).append(true).open(&log), &log);
    command.stdin(Stdio::null()).stdout(file()).stderr(file());
    must(command.spawn(), name)
}

/// The one with `name` has not ended.
pub fn runs(name: &str, child: &mut Child) {
    if let Some(status) = must(child.try_wait(), name) {
        fail(format!("{name} has ended: {status}\n{}", logs()));
    }
}

/// Tries until it works, with `what` to wait for.
pub fn until<T>(what: &str, mut attempt: impl FnMut() -> Result<T, String>) -> T {
    let end = Instant::now() + PATIENCE;
    loop {
        match attempt() {
            Ok(value) => return value,
            Err(why) if Instant::now() > end => fail(format!("no {what}: {why}\n{}", logs())),
            Err(_) => sleep(Duration::from_millis(50)),
        }
    }
}

/// The end of what each of them said.
pub fn logs() -> String {
    let files = must(fs::read_dir(LOGS), LOGS).flatten();
    let mut paths: Vec<_> = files.map(|file| file.path()).collect();
    paths.retain(|path| path.extension().is_some_and(|it| it == "log"));
    paths.sort();
    let mut all = String::new();
    for path in paths {
        let text = fs::read(&path).unwrap_or_default();
        let text = String::from_utf8_lossy(&text);
        let lines: Vec<&str> = text.lines().collect();
        let end = &lines[lines.len().saturating_sub(25)..];
        all += &format!("== {}\n{}\n", path.display(), end.join("\n"));
    }
    all
}

/// What `program` prints, or what it said if it fails.
pub fn ask(program: &str, args: &[&str]) -> Result<String, String> {
    answer(Command::new(program).args(args))
}

/// The same of a `command` that runs as somebody else or somewhere else.
pub fn answer(command: &mut Command) -> Result<String, String> {
    let output = command.output();
    let Output {
        status,
        stdout,
        stderr,
    } = output.map_err(|why| format!("{command:?}: {why}"))?;
    let [out, err] = [stdout, stderr].map(|text| String::from_utf8_lossy(&text).into_owned());
    match status.success() {
        true => Ok(out),
        false => Err(format!("{command:?}: {status}\n{out}{err}")),
    }
}
