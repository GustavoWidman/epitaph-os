//! Has a container go on under one kernel after another. `crun` runs it from
//! the bundle that `container.json` is the configuration of: an image of three
//! layers below an overlay on the disk, each given other owners by an ID-mapped
//! mount, namespaces of users, processes, mounts, names, groups and IPC, a
//! control group with limits, a filter of system calls, hooks and a volume. It
//! has the network of the machine, as a kernel leaves no network namespace to
//! the next one.
//!
//! In it one program serves files on a socket and another never stops to change
//! them. The first process of the machine asks the server, runs more programs
//! in the container and has `crun` say what it knows of it.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{chown, symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::{self, sleep};
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::sys::{self, Pid};
use disk::next::{self, say, Next};
use disk::stay::{compare, make, mount, unmount, DETACH, NODEV, NOEXEC, NOSUID, RDONLY, REMOUNT};

/// How many kernels it goes on under.
const KERNELS: u32 = 6;
/// The one that starts while nothing in the container runs.
const PAUSED: u32 = 3;
/// What the root is on.
const DEVICE: &str = "/dev/vda1";
/// The bundle.
const BUNDLE: &str = "/disk/container";
const CONFIG: &str = include_str!("container.json");
const CRUN: &str = "/nix/profile/container/crun";
/// That of util-linux, which has mounts with other owners.
const MOUNT: &str = "/nix/profile/disk/mount";
const SERVER: &str = "127.0.0.1:8080";
const GROUP: &str = "/sys/fs/cgroup/box";

/// The first program of the container, which ends well once it is told to.
const SERVE: &str = r#"#!/bin/sh
trap 'echo ended > /data/end; exit 7' TERM
httpd -f -p 127.0.0.1:8080 -h /data &
count=0
while :; do
    count=$((count + 1))
    echo $count >> /data/log
    echo $count > /data/next
    mv /data/next /data/count
    sleep 0.05
done
"#;

/// What one looks at who comes later.
const LOOK: &str = r#"#!/bin/sh
echo "$(id -u):$(id -g) $(hostname) $(cat /proc/1/comm)"
echo $(cat /proc/self/uid_map) , $(cat /proc/self/gid_map)
echo $(cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max)
grep -e NoNewPrivs -e Seccomp: -e CapEff /proc/self/status
cat /data/release
hostname other 2>&1
(echo > /proc/sys/kernel/domainname) 2>&1
echo "$1" >> /volume/seen
: > /dev/mqueue/$1
echo /dev/mqueue/*
"#;

const HOOK: &str = r#"#!/bin/sh
state=$(/bin/tr -d ' \n')
/bin/echo "$1 $(/bin/expr "$state" : '.*"id":"\([a-z]*\)')" >> /disk/container/hooks
"#;

fn main() -> ! {
    let next = Next::on_disk();
    mount_all();
    lay_out();
    leave(&["run", "--detach", "--bundle", BUNDLE, "box"]);
    let mut container = Container::begun();
    container.look(0);
    for number in 1..=KERNELS {
        container.goes_on(&next, number);
        say(&format!("the container is there under kernel {number}"));
    }
    container.ends();
    must(unmount(&at("merged"), 0), "unmounting the image");
    must(unmount("/disk", 0), "unmounting the disk");
    must(unmount("/run", DETACH), "unmounting /run");
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("a container went on under {KERNELS} kernels"));
    loop {
        thread::park();
    }
}

fn mount_all() {
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare, "");
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", bare, "");
    for directory in ["/run", "/disk", "/dev/pts"] {
        make(directory);
    }
    mount("devpts", "/dev/pts", "devpts", NOSUID | NOEXEC, "");
    mount("run", "/run", "tmpfs", NOSUID | NODEV, "");
    mount(DEVICE, "/disk", "ext4", 0, "");
}

fn at(name: &str) -> String {
    format!("{BUNDLE}/{name}")
}

fn put(name: &str, text: &str, mode: u32) {
    let path = at(name);
    make(Path::new(&path).parent().and_then(Path::to_str).unwrap());
    must(fs::write(&path, text), &path);
    must(
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)),
        &path,
    );
}

/// Makes the bundle: the layers as an image has them, and an overlay of mounts
/// that give them to the users of the container, as podman makes it.
fn lay_out() {
    put("config.json", CONFIG, 0o644);
    put("hook", HOOK, 0o755);
    put("base/bin/serve", SERVE, 0o755);
    put("base/bin/look", LOOK, 0o755);
    put("base/data/release", "base\n", 0o644);
    put("base/data/log", "", 0o644);
    put("change/data/release", "change\n", 0o644);
    for empty in ["dev", "proc", "sys", "run", "tmp", "volume"] {
        make(&at(&format!("base/{empty}")));
    }
    for directory in ["shell/bin", "upper", "work", "merged", "volume"] {
        make(&at(directory));
    }
    must(fs::copy("/bin/busybox", at("base/bin/busybox")), "busybox");
    for applet in [
        "cat", "echo", "grep", "hostname", "httpd", "id", "mv", "sh", "sleep",
    ] {
        must(
            symlink("busybox", at(&format!("shell/bin/{applet}"))),
            applet,
        );
    }
    // Those that write are the first user and group of the container.
    for directory in ["upper", "volume"] {
        must(chown(at(directory), Some(100_000), Some(200_000)), "chown");
    }
    let layers = ["change", "shell", "base"].map(|layer| {
        let mapped = at(&format!("mapped-{layer}"));
        make(&mapped);
        let owners = "X-mount.idmap=u:0:100000:65536 g:0:200000:65536";
        run(MOUNT, &["--bind", "-o", owners, &at(layer), &mapped]);
        mapped
    });
    let options = format!(
        "lowerdir={},upperdir={},workdir={}",
        layers.join(":"),
        at("upper"),
        at("work")
    );
    mount("overlay", &at("merged"), "overlay", 0, &options);
    for layer in layers {
        must(unmount(&layer, 0), &layer);
    }
}

/// What `program` prints, which has to end well.
fn run(program: &str, args: &[&str]) -> String {
    let output = must(Command::new(program).args(args).output(), program);
    let [out, err] =
        [output.stdout, output.stderr].map(|text| String::from_utf8_lossy(&text).into_owned());
    if !output.status.success() {
        fail(format!("{program} {args:?}: {}\n{out}{err}", output.status));
    }
    out
}

fn crun(args: &[&str]) -> String {
    run(CRUN, &[&["--root", "/run/crun"], args].concat())
}

/// Has `crun` start something that stays, whose output goes to a file.
fn leave(args: &[&str]) {
    let log = "/run/output";
    let file = || must(File::options().create(true).append(true).open(log), log);
    let mut command = Command::new(CRUN);
    command.args(["--root", "/run/crun"]).args(args);
    command.stdin(Stdio::null()).stdout(file()).stderr(file());
    let status = must(command.status(), CRUN);
    if !status.success() {
        let said = must(fs::read_to_string(log), log);
        fail(format!("crun {args:?}: {status}\n{said}"));
    }
}

/// Asks the server for a file, and waits with the last line until `meanwhile`
/// is over.
fn ask(name: &str, meanwhile: impl FnOnce()) -> String {
    let until = Instant::now() + Duration::from_secs(20);
    let mut stream = loop {
        match TcpStream::connect(SERVER) {
            Ok(stream) => break stream,
            // It begins to listen some time after the container is there.
            Err(why) if Instant::now() > until => fail(format!("no server: {why}")),
            Err(_) => sleep(Duration::from_millis(20)),
        }
    };
    must(write!(stream, "GET /{name} HTTP/1.0\r\n"), "asking");
    meanwhile();
    must(stream.write_all(b"\r\n"), "the end of the question");
    let mut answer = String::new();
    must(stream.read_to_string(&mut answer), "an answer");
    match answer.split_once("\r\n\r\n") {
        Some((head, body)) if head.contains(" 200 ") => body.to_string(),
        _ => fail(format!("the server says {answer:?}")),
    }
}

/// How far the program got that never stops.
fn count() -> u32 {
    must(ask("count", || {}).trim().parse(), "a number")
}

struct Container {
    /// Its first program.
    pid: Pid,
    /// Those that came later and stay.
    later: Vec<Pid>,
    /// What each that came and went has left in the volume.
    seen: String,
}

impl Container {
    fn begun() -> Self {
        let state = crun(&["state", "box"]);
        let pid = state.split_once("\"pid\":").and_then(|(_, rest)| {
            let (pid, _) = rest.split_once(',')?;
            pid.trim().parse().ok()
        });
        let own = Self {
            pid: pid.unwrap_or_else(|| fail("crun does not say what it started")),
            later: Vec::new(),
            seen: String::new(),
        };
        expect(own.comm(own.pid), "serve\n".into(), "the first program");
        own
    }

    fn comm(&self, pid: Pid) -> String {
        let path = format!("/proc/{pid}/comm");
        must(fs::read_to_string(&path), &path)
    }

    /// What the kernel and `crun` say of it.
    fn describe(&self) -> Vec<(String, String)> {
        let read = |path: String| {
            let text = must(fs::read_to_string(&path), &path);
            (path, text)
        };
        let mut all = vec![("crun state".to_string(), crun(&["state", "box"]))];
        all.push(("crun list".to_string(), crun(&["list"])));
        for name in ["cpu.max", "cpu.weight", "memory.max", "pids.max"] {
            all.push(read(format!("{GROUP}/{name}")));
        }
        for pid in [&[self.pid], &self.later[..]].concat() {
            let files = [
                "cgroup",
                "comm",
                "cmdline",
                "environ",
                "gid_map",
                "limits",
                "mountinfo",
                "oom_score_adj",
                "uid_map",
            ];
            all.extend(files.map(|name| read(format!("/proc/{pid}/{name}"))));
            let (path, status) = read(format!("/proc/{pid}/status"));
            // The others change while it runs.
            let stay = ["Uid", "Gid", "Groups", "NS", "Cap", "NoNew", "Seccomp"];
            let is_kept = |line: &&str| stay.iter().any(|name| line.starts_with(name));
            let lines: Vec<&str> = status.lines().filter(is_kept).collect();
            all.push((path, lines.join("\n")));
            for name in ["cgroup", "ipc", "mnt", "net", "pid", "user", "uts"] {
                let path = format!("/proc/{pid}/ns/{name}");
                let link = must(fs::read_link(&path), &path);
                all.push((path, link.to_string_lossy().into_owned()));
            }
        }
        all
    }

    /// Starts the `number`th kernel under it, while it answers a question.
    fn goes_on(&mut self, next: &Next, number: u32) {
        next.load(number);
        let is_paused = number == PAUSED;
        let mut before = count();
        let meanwhile = || {
            if is_paused {
                crun(&["pause", "box"]);
                before = self.logged();
            }
            let all = self.describe();
            expect(next::reboot(), Ok(0), "starting the next kernel");
            next::look_at_count(number);
            compare(&all, &self.describe());
            if is_paused {
                sleep(Duration::from_millis(300));
                expect(self.logged(), before, "how far it got while it is paused");
                crun(&["resume", "box"]);
            }
        };
        let answer = ask("release", meanwhile);
        expect(answer.as_str(), "change\n", "what the server has");
        let until = Instant::now() + Duration::from_secs(20);
        while count() <= before {
            if Instant::now() > until {
                fail(format!("it has not gone on since {before}"));
            }
            sleep(Duration::from_millis(20));
        }
        self.look(number);
    }

    /// The last number in the file that the container has changed since it
    /// began, which was in a layer below.
    fn logged(&self) -> u32 {
        let log = must(fs::read_to_string(at("merged/data/log")), "the log");
        let numbers: Vec<&str> = log.lines().collect();
        for (at, number) in numbers.iter().enumerate() {
            expect(number.parse(), Ok(at + 1), "a line of the log");
        }
        numbers.len() as u32
    }

    /// Has one program come and go, and another one come.
    fn look(&mut self, number: u32) {
        let queues = (0..=number).map(|number| format!("/dev/mqueue/kernel-{number}"));
        let queues = queues.collect::<Vec<_>>().join(" ");
        let want = "0:0 box serve\n\
            0 100000 65536 , 0 200000 65536\n\
            67108864 100\n\
            CapEff:\t00000000000000cb\n\
            NoNewPrivs:\t1\n\
            Seccomp:\t2\n\
            change\n\
            hostname: sethostname: Function not implemented\n\
            /bin/look: line 8: can't create /proc/sys/kernel/domainname: Read-only file system\n";
        let want = format!("{want}{queues}\n");
        let name = format!("kernel-{number}");
        let looked = crun(&["exec", "--no-new-privs", "box", "look", &name]);
        expect(looked, want, "what one sees who comes later");
        self.seen += &format!("{name}\n");
        let seen = must(fs::read_to_string(at("volume/seen")), "the volume");
        expect(&seen, &self.seen, "what is in the volume");
        let file = format!("/run/later-{number}");
        leave(&[
            "exec",
            "--detach",
            "--pid-file",
            &file,
            "box",
            "sleep",
            "9999",
        ]);
        let pid = must(fs::read_to_string(&file), &file);
        self.later.push(must(pid.trim().parse(), "a process"));
    }

    /// Has `crun` end it, after which nothing of it is there but what it wrote.
    fn ends(&self) {
        crun(&["kill", "box", "TERM"]);
        // The first of its namespace has not ended while others there wait for a
        // parent that is not in it.
        for &pid in &self.later {
            expect(
                sys::term_signal(sys::wait(pid)),
                Some(9),
                "one that came later",
            );
        }
        expect(sys::exit_code(sys::wait(self.pid)), Some(7), "how it ended");
        crun(&["delete", "box"]);
        expect(
            Path::new(GROUP).exists(),
            false,
            "whether its group is there",
        );
        expect(
            crun(&["list", "--quiet"]).as_str(),
            "",
            "what crun knows of",
        );
        let hooks = must(fs::read_to_string(at("hooks")), "the hooks");
        expect(
            hooks.as_str(),
            "started box\nstopped box\n",
            "what the hooks saw",
        );
        let ended = must(fs::read_to_string(at("upper/data/end")), "its last words");
        expect(ended.as_str(), "ended\n", "its last words");
        self.logged();
        for name in ["upper/data/log", "upper/data/count", "volume/seen"] {
            let meta = must(fs::metadata(at(name)), name);
            expect((meta.uid(), meta.gid()), (100_000, 200_000), name);
        }
        expect(
            must(fs::metadata(at("base/data/log")), "a layer").len(),
            0,
            "a layer",
        );
    }
}
