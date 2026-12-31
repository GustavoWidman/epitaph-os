//! Has control groups go on under one kernel after another, with those that are
//! in them: what somebody set, what was counted, who pays for memory, whoever
//! waits for news of a group, and namespaces that begin at one.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::time::Duration;

use cases::cpu;
use cases::cputime::{clock, clock_of};
use cases::groups::{hog, map, memfd, spawn_in, touch, usage, Group};
use cases::identity::{expect, must};
use cases::namespaces::{
    get, mount_at, turns, unshare, CLONE_NEWCGROUP, CLONE_NEWNS, MS_PRIVATE, MS_REC,
};
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{at, call, text, Sys, EAGAIN, ENOENT, EPERM};
use cases::supervise::{alive, pause, poll, put_down, ready, shared, until, POLLPRI};
use cases::sys::{self, Pid};
use cases::watches::{shown, Inotify, IN_MODIFY};
use disk::next::{self, say, Next};
use disk::stay::{self, compare, make, mount, Child, BIND, NODEV, NOEXEC, NOSUID, RDONLY, REMOUNT};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
const MIB: u64 = 1 << 20;
const PATIENCE: Duration = Duration::from_secs(20);

fn main() -> ! {
    let next = Next::on_disk();
    must(pty::set(0, TIOCSCTTY, 0), "TIOCSCTTY");
    stay::begin();
    mount_all();
    let mut all = Scene::new();
    for number in 1..=KERNELS {
        all.change(number);
        next.load(number);
        let before = describe();
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before, &describe());
        all.look(number);
        say(&format!("the groups go on under kernel {number}"));
    }
    all.end();
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("groups went on under {KERNELS} kernels"));
    loop {
        std::thread::park();
    }
}

fn mount_all() {
    let bare = NOSUID | NODEV | NOEXEC;
    make("/sys");
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare, "");
}

/// The files that say what happens all the time, or that a kernel counts anew.
/// Whose programs read from the disk has other sums by then; see [`Sender`].
const OTHERS: [&str; 9] = [
    "cpu.stat",
    "cpu.stat.local",
    "cpu.pressure",
    "io.pressure",
    "io.stat",
    "irq.pressure",
    "memory.pressure",
    "memory.current",
    "memory.peak",
];
/// What of `memory.stat` stays: the pages of programs that nobody runs.
const STAYS: [&str; 3] = ["anon ", "shmem ", "pgscan "];

/// What the kernel says of each group and of each file in it, and of where all
/// processes are.
fn describe() -> Vec<(String, String)> {
    let mut all = Vec::new();
    add_group(&Group::root().at(""), &mut all);
    let mut pids: Vec<u32> = must(fs::read_dir("/proc"), "/proc")
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    for pid in pids {
        for name in ["cgroup", "cpuset"] {
            let path = format!("/proc/{pid}/{name}");
            all.push((path.clone(), must(fs::read_to_string(&path), &path)));
        }
        let path = format!("/proc/{pid}/status");
        let status = must(fs::read_to_string(&path), &path);
        let cpus = status.lines().filter(|line| line.starts_with("Cpus_"));
        all.push((path, cpus.collect::<Vec<_>>().join("\n")));
    }
    all
}

fn add_group(path: &str, all: &mut Vec<(String, String)>) {
    let entries = must(fs::read_dir(path), path);
    let names = entries.map(|entry| must(entry, path).file_name().into_string().unwrap());
    let mut names: Vec<String> = names.collect();
    names.sort_unstable();
    all.push((path.into(), format!("{} {}", seen(path), attributes(path))));
    for name in names {
        let path = format!("{path}/{name}");
        let of = must(fs::metadata(&path), &path);
        if of.is_dir() {
            add_group(&path, all);
            continue;
        }
        all.push((path.clone(), seen(&path)));
        if OTHERS.contains(&&*name) || of.mode() & 0o444 == 0 {
            continue;
        }
        let mut text = must(fs::read_to_string(&path), &path);
        if name == "memory.stat" {
            let stays = |line: &&str| STAYS.iter().any(|stays| line.starts_with(stays));
            text = text.lines().filter(stays).collect::<Vec<_>>().join("\n");
        }
        all.push((format!("what {path} says"), text));
    }
}

fn seen(path: &str) -> String {
    let of = must(fs::metadata(path), path);
    let owner = (of.uid(), of.gid());
    let mut about = format!(
        "device {:x} ino {} mode {:o} links {} owner {owner:?}",
        of.dev(),
        of.ino(),
        of.mode(),
        of.nlink(),
    );
    // A file that nobody changed has the time at which a kernel first needed
    // it, on Linux as well.
    if of.is_dir() || owner != (0, 0) {
        about += &format!(" changed {}.{}", of.mtime(), of.mtime_nsec());
    }
    about
}

/// The extended attributes that a manager of services keeps at its groups.
const ATTRIBUTES: [&str; 2] = ["user.invocation_id", "trusted.delegate"];

fn attributes(path: &str) -> String {
    let get = |name: &str| {
        let mut value = [0u8; 64];
        let args = [&text(path), &text(name)].map(at);
        let args = [args[0], args[1], value.as_mut_ptr() as u64, 64];
        let len = call(Sys::getxattr, args).ok()?;
        Some(String::from_utf8_lossy(&value[..len as usize]).into_owned())
    };
    format!("{:?}", ATTRIBUTES.map(get))
}

/// Sets the attributes of the directory of `group`.
fn mark(group: &Group) {
    let value = "a7f3";
    for name in ATTRIBUTES {
        let (path, name) = (text(&group.at("")), text(name));
        let args = [at(&path), at(&name), value.as_ptr() as u64, 4, 0];
        must(call(Sys::setxattr, args), "setxattr");
    }
}

fn number(path: &str) -> u64 {
    must(must(fs::read_to_string(path), path).trim().parse(), path)
}

/// The number after `total=` in the line `some` of a file of pressure.
fn stalled(path: &str) -> u64 {
    let text = must(fs::read_to_string(path), path);
    let line = text.lines().find(|line| line.starts_with("some "));
    let total = line.and_then(|line| line.split("total=").nth(1));
    must(total.unwrap_or_default().parse(), path)
}

/// The groups, and who is in them.
struct Scene {
    slice: Group,
    service: Group,
    in_service: Child,
    frozen: Frozen,
    busy: Busy,
    full: Full,
    moved: Moved,
    ended: Ended,
    watched: Watched,
    contained: Contained,
    kept: KeptNamespaces,
    sender: Sender,
    /// The most that an opening of `memory.peak` saw since it was written to.
    peak: File,
    seen_peak: u64,
    last_inode: u64,
    /// The page faults in all groups before the last kernel ended. A page of a
    /// program may have to come from the disk again.
    faults: [u64; 2],
}

impl Scene {
    fn new() -> Self {
        Group::root().set("cgroup.subtree_control", "+cpu +memory +pids +cpuset +io");
        let slice = Group::new("system.slice", "");
        slice.set("cgroup.subtree_control", "+cpu +memory +pids +cpuset +io");
        let service = slice.below("web.service");
        limit(&service);
        is_changed(&service, &slice);
        mark(&service);
        let in_service = Child {
            name: "in a service",
            pid: spawn_in(&service, || {
                touch(4 * MIB);
                stay::answer(forks_as_far_as_it_may())
            }),
        }
        .ready();
        let mut options = OpenOptions::new();
        let path = service.at("memory.peak");
        let mut peak = must(options.read(true).write(true).open(&path), &path);
        must(peak.write_all(b"reset"), "writing to memory.peak");
        let seen_peak = Self::read_peak(&mut peak);
        Self {
            frozen: Frozen::new(&slice),
            busy: Busy::new(&slice),
            full: Full::new(&slice),
            moved: Moved::new(&slice),
            ended: Ended::new(&slice),
            watched: Watched::new(&slice),
            contained: Contained::new(&slice),
            kept: KeptNamespaces::new(&slice),
            sender: Sender::new(&slice),
            slice,
            service,
            in_service,
            peak,
            seen_peak,
            last_inode: 0,
            faults: [0; 2],
        }
    }

    fn read_peak(peak: &mut File) -> u64 {
        let mut text = String::new();
        must(peak.rewind(), "a rewind");
        must(peak.read_to_string(&mut text), "memory.peak");
        must(text.trim().parse(), "memory.peak")
    }

    fn count_faults(&self) -> [u64; 2] {
        ["pgfault ", "pgmajfault "].map(|name| self.slice.number("memory.stat", name))
    }

    /// What changes before a kernel ends, for the next one to know.
    fn change(&mut self, number: u32) {
        self.watched.change(number);
        self.busy.note();
        self.sender.send();
        // A group that comes and goes takes a number with it.
        let passing = self.slice.below("passing");
        self.last_inode = must(fs::metadata(passing.at("")), "a group").ino();
        self.faults = self.count_faults();
    }

    fn look(&mut self, number: u32) {
        let mut faults = self.count_faults().into_iter().zip(self.faults);
        let is_kept = faults.all(|(now, then)| now >= then);
        expect(is_kept, true, "the page faults so far");
        self.in_service.look();
        self.frozen.look();
        self.busy.look();
        self.full.look();
        self.moved.look();
        self.ended.look();
        self.watched.look(number);
        self.contained.0.look();
        self.kept.look();
        self.sender.look();
        let peak = Self::read_peak(&mut self.peak);
        expect(peak >= self.seen_peak, true, "the peak of an opening");
        expect(peak < 32 * MIB, true, "a peak of its own");
        self.seen_peak = peak;
        let passing = self.slice.below("passing");
        let inode = must(fs::metadata(passing.at("")), "a group").ino();
        expect(inode > self.last_inode, true, "the number of a new group");
    }

    fn end(self) {
        self.frozen.end();
        self.full.end();
        self.moved.end();
        self.ended.end();
        self.busy.end();
        self.contained.end();
        self.kept.end();
        self.sender.group.remove();
        drop(self.watched);
        // It had one CPU for as long as its group had no more.
        let cpus_of = |pid| must(cpu::affinity_of(pid), "sched_getaffinity");
        Group::root().set("cgroup.procs", self.in_service.pid);
        let cpus = cpus_of(self.in_service.pid);
        expect(cpus, cpus_of(0), "the CPUs of one that left a group");
        self.in_service.end();
        self.service.remove();
        // The pages of all that ran in it are free, whichever kernel charged
        // them.
        let what = "the memory of a group in which nobody is left";
        until(what, || {
            self.slice.read("memory.stat").contains("anon 0\n")
                && self.slice.number("pids.current", "") == 0
        });
        self.slice.remove();
    }
}

/// Changes all that there is to change of `group`.
fn limit(group: &Group) {
    group.set("cgroup.subtree_control", "");
    for (file, value) in [
        ("cgroup.max.depth", "3"),
        ("cgroup.max.descendants", "7"),
        ("cpu.weight", "57"),
        ("cpu.max", "90000 100000"),
        ("cpuset.cpus", "0"),
        ("cpuset.cpus.exclusive", "0"),
        ("cpuset.mems", "0"),
        ("io.weight", "default 70"),
        ("memory.max", "67108864"),
        ("memory.high", "62914560"),
        ("memory.low", "8388608"),
        ("memory.min", "4194304"),
        ("memory.swap.max", "1048576"),
        ("memory.oom.group", "1"),
        ("pids.max", "4"),
    ] {
        group.set(file, value);
    }
    must(chown(group.at(""), Some(5), Some(6)), "chown");
    let procs = group.at("cgroup.procs");
    must(chown(&procs, Some(5), Some(6)), "chown");
    let mode = fs::Permissions::from_mode(0o664);
    must(fs::set_permissions(&procs, mode), "chmod");
}

/// Fails for a file that takes a value and has that of a new group: a kernel
/// that forgets it would pass.
fn is_changed(group: &Group, above: &Group) {
    // The others are changed in another group, take no value to keep, or need
    // CPUs that nobody else has.
    const ELSEWHERE: [&str; 9] = [
        "cgroup.freeze",
        "cgroup.pressure",
        "cgroup.procs",
        "cgroup.subtree_control",
        "cgroup.threads",
        "cgroup.type",
        "cpuset.cpus.partition",
        "memory.peak",
        "memory.swap.peak",
    ];
    let fresh = above.below("fresh");
    for entry in must(fs::read_dir(fresh.at("")), "a new group") {
        let name = must(entry, "an entry").file_name();
        let name = name.to_str().expect("a name of the kernel's");
        let mode = must(fs::metadata(fresh.at(name)), name).mode();
        let is_known = ELSEWHERE.contains(&name) || name.ends_with(".pressure");
        if mode & 0o600 != 0o600 || is_known {
            continue;
        }
        if group.read(name) == fresh.read(name) {
            cases::fail(format!("{name} has the value of a new group"));
        }
    }
}

/// Finds each time that its group lets it have three children more.
fn forks_as_far_as_it_may() -> impl FnMut() {
    move || {
        let children: Vec<Pid> = (0..3).map(|_| sys::spawn(pause)).collect();
        const SIGCHLD: u64 = 17;
        let more = call(Sys::clone, [SIGCHLD, 0, 0, 0, 0]);
        if more == Ok(0) {
            loop {
                pause();
            }
        }
        expect(more, Err(EAGAIN), "one more than pids.max");
        for child in children {
            must(call(Sys::kill, [child as u64, 9]), "kill");
            sys::wait(child);
        }
    }
}

/// A group that is frozen the whole time, with somebody who counts if it is not.
struct Frozen {
    group: Group,
    counter: &'static std::sync::atomic::AtomicU64,
    counted: u64,
    pid: Pid,
    events: File,
}

impl Frozen {
    fn new(above: &Group) -> Self {
        let group = above.below("frozen");
        let [counter] = shared::<1>();
        let pid = spawn_in(&group, || cases::supervise::count(counter));
        cases::supervise::until_counted("one that counts", counter);
        let path = group.at("cgroup.events");
        let events = must(File::open(&path), &path);
        read_again(&events);
        group.set("cgroup.freeze", 1);
        // The file says so a moment before the news of it is out, and what comes
        // after the last look would be news of the group later.
        let told = poll(events.as_raw_fd(), POLLPRI, PATIENCE) & POLLPRI;
        expect(told, POLLPRI, "news of a group that froze");
        let is_frozen = read_again(&events).contains("frozen 1\n");
        expect(is_frozen, true, "a group that froze");
        Self {
            counted: counter.load(std::sync::atomic::Ordering::Relaxed),
            group,
            counter,
            pid,
            events,
        }
    }

    fn look(&self) {
        let counted = self.counter.load(std::sync::atomic::Ordering::Relaxed);
        expect(counted, self.counted, "what one in a frozen group counts");
        let told = ready(self.events.as_raw_fd(), POLLPRI) & POLLPRI;
        expect(told, 0, "news of a group that stays frozen");
    }

    fn end(self) {
        self.group.set("cgroup.freeze", 0);
        self.group.until_event("frozen", 0);
        cases::supervise::until_counted("one that is thawed", self.counter);
        must(call(Sys::kill, [self.pid as u64, 9]), "kill");
        sys::wait(self.pid);
        self.group.remove();
    }
}

fn read_again(mut file: &File) -> String {
    let mut text = String::new();
    must(file.rewind(), "a rewind");
    must(file.read_to_string(&mut text), "reading again");
    text
}

/// Two that compute in a group that has little time.
struct Busy {
    group: Group,
    pids: [Pid; 2],
    /// On the pressure of the group, and on that of the machine.
    triggers: [File; 2],
    used: Duration,
    periods: u64,
    stalled: [u64; 2],
}

const PRESSURE: &str = "/proc/pressure/cpu";

impl Busy {
    fn new(above: &Group) -> Self {
        let group = above.below("busy");
        let pids = [hog(&group, true), hog(&group, true)];
        // By then they have freed the memory that they began with. With a limit
        // they may stop before that, and the numbers of a kernel would have it.
        until("two that compute", || {
            pids.iter()
                .all(|&pid| clock(clock_of(pid)) > Duration::from_millis(50))
        });
        group.set("cpu.max", "5000 100000");
        let triggers = [&*group.at("cpu.pressure"), PRESSURE].map(|path| {
            let mut options = OpenOptions::new();
            let mut trigger = must(options.read(true).write(true).open(path), path);
            // It tells at most once in each half second, the shortest there is.
            must(trigger.write_all(b"some 25000 500000\0"), path);
            trigger
        });
        let mut busy = Self {
            group,
            pids,
            triggers,
            used: Duration::ZERO,
            periods: 0,
            stalled: [0; 2],
        };
        busy.note();
        busy
    }

    fn note(&mut self) {
        let used = usage(&self.group);
        expect(used >= self.used, true, "the time that a group used");
        let periods = self.group.number("cpu.stat", "nr_throttled ");
        expect(periods >= self.periods, true, "how often it had no time");
        let stalled = [&*self.group.at("cpu.pressure"), PRESSURE].map(stalled);
        let grows = stalled
            .iter()
            .zip(self.stalled)
            .all(|(now, then)| *now >= then);
        expect(grows, true, "for how long tasks could not run");
        (self.used, self.periods, self.stalled) = (used, periods, stalled);
    }

    fn look(&mut self) {
        self.note();
        let (used, start) = (self.used, std::time::Instant::now());
        let periods = self.periods;
        until("a group that runs out of time again", || {
            self.group.number("cpu.stat", "nr_throttled ") > periods + 2
        });
        // Of 5 ms in 100, and of what it may take at once.
        let most = start.elapsed() / 10 + Duration::from_millis(60);
        let more = usage(&self.group) - used;
        if more > most {
            cases::fail(format!("a group used {more:?} and not {most:?} at most"));
        }
        // The first may be of before.
        for trigger in self.triggers.iter().chain(&self.triggers) {
            let told = poll(trigger.as_raw_fd(), POLLPRI, PATIENCE);
            expect(told & POLLPRI, POLLPRI, "a trigger that tells of a stall");
        }
    }

    fn end(self) {
        self.group.set("cgroup.kill", 1);
        for pid in self.pids {
            expect(sys::term_signal(sys::wait(pid)), Some(9), "a busy one");
        }
        self.group.remove();
    }
}

/// A group that has as much memory as it may, none of which can go.
struct Full {
    group: Group,
    child: Child,
}

impl Full {
    fn new(above: &Group) -> Self {
        let group = above.below("full");
        group.set("cgroup.pressure", 0);
        group.set("memory.swap.max", 0);
        group.set("memory.oom.group", 1);
        const BYTES: u64 = 16 * MIB;
        let pages = (0..BYTES).step_by(4096);
        let start = map(BYTES);
        let child = Child {
            name: "in a full group",
            pid: spawn_in(&group, || {
                let look = |value: u8| {
                    for page in pages.clone() {
                        let byte = (start + page) as *mut u8;
                        // SAFETY: the byte is in the mapping.
                        let old = unsafe { byte.replace(value) };
                        expect(old, value.wrapping_sub(1), "a byte of a full group");
                    }
                };
                let mut value = 0;
                stay::answer(|| {
                    value += 1;
                    look(value);
                })
            }),
        }
        .ready();
        let used = number(&group.at("memory.current"));
        group.set("memory.max", used);
        child.look();
        Self { group, child }
    }

    fn look(&self) {
        self.child.look();
        expect(self.group.number("memory.events", "oom_kill "), 0, "ends");
    }

    fn end(self) {
        self.look();
        self.child.end();
        self.group.remove();
    }
}

/// A group in which nobody is but while a program writes to the disk, so that
/// what it sent is the same before and after a kernel.
struct Sender {
    group: Group,
    said: String,
}

impl Sender {
    const BYTES: u64 = 256 << 10;

    fn new(above: &Group) -> Self {
        let group = above.below("sender");
        let mut sender = Self {
            group,
            said: String::new(),
        };
        sender.send();
        let disk = sender.said.split(' ').next().unwrap_or_default();
        sender.group.set("io.weight", "default 250");
        sender.group.set("io.weight", format!("{disk} 30"));
        sender
    }

    fn written(&self) -> u64 {
        let number = |field: &str| field.strip_prefix("wbytes=")?.parse::<u64>().ok();
        self.said.split(' ').find_map(number).unwrap_or(0)
    }

    fn send(&mut self) {
        let before = self.written();
        let pid = spawn_in(&self.group, || {
            let mut file = must(File::create("/sent"), "/sent");
            must(file.write_all(&vec![1; Self::BYTES as usize]), "a write");
            must(file.sync_all(), "fsync");
            0
        });
        expect(sys::wait(pid), 0, "one that writes to the disk");
        self.said = self.group.read("io.stat");
        let more = self.written() - before;
        expect(more >= Self::BYTES, true, "the bytes written");
    }

    fn look(&self) {
        expect(self.group.read("io.stat"), self.said.clone(), "io.stat");
    }
}

/// One that came with memory from another group, which pays for that still.
struct Moved {
    first: Group,
    second: Group,
    child: Child,
}

impl Moved {
    const PRIVATE: u64 = 3 * MIB;
    const SHARED: u64 = 2 * MIB;

    fn new(above: &Group) -> Self {
        let (first, second) = (above.below("first"), above.below("second"));
        let child = Child {
            name: "that moved",
            pid: spawn_in(&first, || {
                touch(Self::PRIVATE);
                let file = memfd();
                must(cases::groups::fill(&file, Self::SHARED), "a file in memory");
                stay::answer(move || {
                    let size = must(file.metadata(), "a file in memory").len();
                    expect(size, Self::SHARED, "the size of a file in memory");
                })
            }),
        }
        .ready();
        second.set("cgroup.procs", child.pid);
        let moved = Self {
            first,
            second,
            child,
        };
        moved.look();
        moved
    }

    fn look(&self) {
        self.child.look();
        let anon = self.first.number("memory.stat", "anon ");
        expect(anon >= Self::PRIVATE, true, "what the first one pays for");
        let shmem = self.first.number("memory.stat", "shmem ");
        expect(shmem, Self::SHARED, "a file that the first one pays for");
        expect(self.second.number("memory.stat", "shmem "), 0, "the second");
        let all = self.first.number("memory.current", "");
        expect(all >= anon + shmem, true, "all that the first one pays for");
        expect(all < anon + shmem + 2 * MIB, true, "and no more");
    }

    fn end(self) {
        self.child.end();
        for group in [&self.first, &self.second] {
            until("memory that comes back to who paid for it", || {
                let stat = group.read("memory.stat");
                stat.contains("anon 0\n") && stat.contains("shmem 0\n")
            });
            group.remove();
        }
    }
}

/// One that ended in a group that is removed, and that nobody waited for yet.
struct Ended(Pid);

impl Ended {
    fn new(above: &Group) -> Self {
        let group = above.below("ended");
        let pid = spawn_in(&group, || 7);
        until("the end of a child", || !alive(pid));
        group.remove();
        let ended = Self(pid);
        ended.look();
        ended
    }

    fn look(&self) {
        let path = format!("/proc/{}/cgroup", self.0);
        let line = must(fs::read_to_string(&path), &path);
        expect(line.as_str(), "0::/system.slice/ended (deleted)\n", &path);
    }

    fn end(self) {
        expect(sys::exit_code(sys::wait(self.0)), Some(7), "how it ended");
    }
}

/// A group whose processes come and go, and who hears of that.
struct Watched {
    group: Group,
    inside: Option<Pid>,
    events: File,
    inotify: Inotify,
    watch: i32,
    /// Waits in `poll` while a kernel starts.
    waiting: Option<Pid>,
}

impl Watched {
    fn new(above: &Group) -> Self {
        let group = above.below("watched");
        let path = group.at("cgroup.events");
        let events = must(File::open(&path), &path);
        read_again(&events);
        let inotify = Inotify::open();
        let watch = inotify.add(&path, IN_MODIFY);
        Self {
            group,
            inside: None,
            events,
            inotify,
            watch,
            waiting: None,
        }
    }

    /// Changes something that nobody has read when an even kernel ends.
    fn change(&mut self, number: u32) {
        if number.is_multiple_of(2) {
            self.toggle();
            return;
        }
        self.waiting = Some(sys::spawn(|| {
            let told = poll(self.events.as_raw_fd(), POLLPRI, 6 * PATIENCE);
            i32::from(told & POLLPRI == 0)
        }));
        // It is at rest in the call as well as on its way there.
        std::thread::sleep(Duration::from_millis(50));
    }

    /// Has somebody come, or go.
    fn toggle(&mut self) {
        match self.inside.take() {
            Some(pid) => {
                must(call(Sys::kill, [pid as u64, 9]), "kill");
                sys::wait(pid);
            }
            None => self.inside = Some(spawn_in(&self.group, pause)),
        }
    }

    fn look(&mut self, number: u32) {
        if let Some(pid) = self.waiting.take() {
            expect(self.is_told(), false, "news of a group that did not change");
            let args = [pid as u64, 0, sys::WNOHANG as u64, 0];
            expect(call(Sys::wait4, args), Ok(0), "one still waits");
            expect(self.heard(), String::new(), "what inotify hears");
            self.toggle();
            expect(sys::exit_code(sys::wait(pid)), Some(0), "who waited");
        }
        expect(self.is_told(), true, "news of a group");
        expect(self.heard(), "events: MODIFY".into(), "what inotify hears");
        let populated = u32::from(self.inside.is_some());
        let line = format!("populated {populated}\n");
        let text = read_again(&self.events);
        expect(
            text.contains(&line),
            true,
            &format!("{line:?} under {number}"),
        );
        expect(self.is_told(), false, "the same news again");
    }

    fn is_told(&self) -> bool {
        ready(self.events.as_raw_fd(), POLLPRI) & POLLPRI != 0
    }

    fn heard(&self) -> String {
        shown(&self.inotify.events(), &[(self.watch, "events")])
    }
}

/// A group that is handed to a namespace which begins at it, with somebody who
/// makes groups in there and has files open that take no more than that allows.
struct Contained(Child, Group);

impl Contained {
    /// Where it sees its own groups.
    const INNER: &str = "/inner-groups";

    fn new(above: &Group) -> Self {
        let root = Group::root();
        mount("none", &root.at(""), "", REMOUNT, "nsdelegate");
        make(Self::INNER);
        let group = above.below("contained");
        let outside = above.at("cgroup.procs");
        let begin = || {
            must(unshare(CLONE_NEWCGROUP | CLONE_NEWNS), "namespaces");
            mount("none", "/", "", MS_PRIVATE | MS_REC, "");
            mount("inner", Self::INNER, "cgroup2", 0, "");
            Self::goes_on(&outside)
        };
        let pid = spawn_in(&group, || stay::answer(begin()));
        let child = Child {
            name: "in a namespace of groups",
            pid,
        };
        Self(child.ready(), group)
    }

    fn goes_on(outside: &str) -> impl FnMut() {
        let inner = |name: &str| format!("{}/{name}", Self::INNER);
        let open = |path: &str| {
            let mut options = OpenOptions::new();
            must(options.read(true).write(true).open(path), path)
        };
        let write = |mut file: &File, text: &str| {
            let written = file.write_all(text.as_bytes()).err();
            written.and_then(|err| err.raw_os_error())
        };
        let outside = open(outside);
        let [procs, freeze, pressure] =
            ["cgroup.procs", "cgroup.freeze", "cpu.pressure"].map(|name| open(&inner(name)));
        let mut round = 0;
        move || {
            expect(&*get("self", "cgroup"), "0::/\n", "its group");
            expect(&*get("1", "cgroup"), "0::/../..\n", "one above");
            let shown = mount_at(Self::INNER).map(|mount| mount.part);
            expect(shown.as_deref(), Some("/"), "what its mount shows");
            let trigger = "some 100000 2000000\0";
            expect(write(&freeze, "0"), Some(EPERM), "a setting of its root");
            expect(write(&pressure, trigger), Some(EPERM), "a trigger there");
            expect(write(&outside, "0"), Some(ENOENT), "a way out");
            for older in 0..round {
                let path = inner(&format!("below-{older}"));
                expect(fs::exists(&path).ok(), Some(true), &path);
            }
            let below = inner(&format!("below-{round}"));
            must(fs::create_dir(&below), &below);
            must(fs::write(format!("{below}/cgroup.procs"), "0"), &below);
            let line = format!("0::/below-{round}\n");
            expect(get("self", "cgroup"), line, "its group further down");
            expect(write(&procs, "0"), None, "the way back");
            round += 1;
        }
    }

    fn end(self) {
        let Self(child, group) = self;
        child.end();
        for number in 0..=KERNELS {
            let below = group.at(&format!("below-{number}"));
            must(fs::remove_dir(&below), &below);
        }
        group.remove();
        mount("none", &Group::root().at(""), "", REMOUNT, "");
    }
}

/// Namespaces that begin at groups which are removed: somebody is in one, and
/// nothing but an open file and nothing but a mount keeps the others.
struct KeptNamespaces {
    inside: Child,
    /// Has the mount.
    shows: Child,
    file: File,
    inode: u64,
    /// What somebody in the first and the second sees of its own group.
    seen: [String; 2],
}

impl KeptNamespaces {
    const PLACE: &str = "/kept-namespace";

    fn new(above: &Group) -> Self {
        let inside = Child {
            name: "whose namespace begins at a group that is removed",
            pid: Self::begins_at(above, "leaves", || stay::answer(|| {})),
        }
        .ready();
        let ends = Self::begins_at(above, "opened", pause);
        let path = format!("/proc/{ends}/ns/cgroup");
        let file = must(File::open(&path), &path);
        put_down(ends);
        let ends = Self::begins_at(above, "mounted", pause);
        must(File::create(Self::PLACE), Self::PLACE);
        let shows = Child::new("with a mount that shows a namespace of groups", || {
            must(unshare(CLONE_NEWNS), "mounts of its own");
            mount("none", "/", "", MS_PRIVATE | MS_REC, "");
            mount(
                &format!("/proc/{ends}/ns/cgroup"),
                Self::PLACE,
                "",
                BIND,
                "",
            );
            let mut seen = None;
            move || {
                let now = Self::seen_from(&must(File::open(Self::PLACE), Self::PLACE));
                expect(&now, seen.get_or_insert_with(|| now.clone()), "its group");
            }
        });
        put_down(ends);
        let mut own = Self {
            inode: must(file.metadata(), "a namespace").ino(),
            seen: Default::default(),
            inside,
            shows,
            file,
        };
        own.seen = own.sees();
        for seen in &own.seen {
            expect(seen.starts_with("0::/.."), true, "a group above it");
        }
        own
    }

    /// One in a namespace that begins at a new group, which it has left and
    /// which is gone.
    fn begins_at(above: &Group, name: &str, then: impl FnOnce() -> i32) -> Pid {
        let group = above.below(name);
        let (here, there) = turns();
        let pid = spawn_in(&group, || {
            must(unshare(CLONE_NEWCGROUP), "a namespace");
            there.pass();
            then()
        });
        here.take();
        Group::root().set("cgroup.procs", pid);
        group.remove();
        here.give();
        pid
    }

    /// What somebody who enters the namespace that `file` is of sees of itself.
    fn seen_from(file: &File) -> String {
        let (from, to) = sys::pipe_pair();
        let pid = sys::spawn(|| {
            must(call(Sys::setns, [file.as_raw_fd() as u64, 0]), "setns");
            must(sys::write_all(to, get("self", "cgroup").as_bytes()), "it");
            0
        });
        cases::supervise::close(to);
        let text = must(sys::read_to_end(from), "what it sees");
        cases::supervise::close(from);
        expect(sys::exit_code(sys::wait(pid)), Some(0), "how it ended");
        String::from_utf8_lossy(&text).into_owned()
    }

    fn sees(&self) -> [String; 2] {
        let path = format!("/proc/{}/ns/cgroup", self.inside.pid);
        let of_inside = must(File::open(&path), &path);
        [&of_inside, &self.file].map(Self::seen_from)
    }

    fn look(&self) {
        self.inside.look();
        self.shows.look();
        let inode = must(self.file.metadata(), "a namespace").ino();
        expect(inode, self.inode, "the number of a namespace");
        expect(self.sees(), self.seen.clone(), "its group from inside");
    }

    fn end(self) {
        self.inside.end();
        self.shows.end();
    }
}
