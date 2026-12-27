//! Has programs go on in PID namespaces of their own under one kernel after
//! another: some levels deep, with the zombies, orphans and sessions of a
//! container, with sockets and pidfds that name who has ended, and with the
//! mounts that a container has in `/proc`. Each looks itself whether everybody
//! has the numbers that they had. The first process looks whether the kernel
//! says the same of all of them, and starts the next one.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

use cases::identity::{expect, must};
use cases::namespaces::{
    self, get, listns, map_to_root, namespace, turns, unshare, Turn, CLONE_NEWNS, CLONE_NEWPID,
    CLONE_NEWUSER, MS_PRIVATE, MS_REC,
};
use cases::net::SOCK_STREAM;
use cases::raw::*;
use cases::supervise::{
    clone3, pause, pidfd_open, poll, put_down, ready, until, CloneArgs, PATIENCE, POLLIN,
};
use cases::sys::{self, Pid, SIGKILL};
use cases::ucred;
use cases::unix::{pair, receive_files, send_files};
use disk::next::{self, say, Next};
use disk::stay::{
    self, compare, mount, names, Child, BIND, NODEV, NOEXEC, NOSUID, RDONLY, REMOUNT,
};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
const PR_SET_CHILD_SUBREAPER: u64 = 36;
const NOTHING: &str = "/dev/null";

fn main() -> ! {
    let next = Next::on_disk();
    stay::begin();
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("tmpfs", "/tmp", "tmpfs", NOSUID | NODEV, "mode=1777");
    let children = vec![
        Child::new("with levels below it", levels),
        Child::new("with a society", || within(society)),
        Child::new("whose namespace ends", ends),
        Child::new("whose threads have children elsewhere", elsewhere),
        Child::new("with messages of one that has ended", messages),
        Child::new("with the mounts of a container", contained),
        Child::new("with many namespaces", many),
    ];
    for number in 1..=KERNELS {
        next.load(number);
        let before = describe();
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before, &describe());
        children.iter().for_each(Child::look);
        say(&format!("the numbers are kept under kernel {number}"));
    }
    children.into_iter().for_each(Child::end);
    say(&format!(
        "processes kept their numbers under {KERNELS} kernels"
    ));
    loop {
        thread::park();
    }
}

/// What the kernel says of the numbers of all threads, and of what they see.
fn describe() -> Vec<(String, String)> {
    let listed = must(listns(0, CLONE_NEWPID, 0, 1000), "listns");
    let mut all = vec![("the PID namespaces".to_string(), format!("{listed:?}"))];
    let numbers = |directory: &str| -> BTreeSet<Pid> {
        let names = names(directory).into_iter();
        names
            .filter_map(|name| name.to_str()?.parse().ok())
            .collect()
    };
    for pid in numbers("/proc") {
        for tid in numbers(&format!("/proc/{pid}/task")) {
            let thread = format!("{pid}/task/{tid}");
            let status = get(&thread, "status");
            let of_numbers = ["Name:", "State: Z", "Tgid:", "PPid:", "NS"];
            let is_one = |line: &&str| of_numbers.iter().any(|name| line.starts_with(name));
            let mut lines: Vec<String> = status.lines().filter(is_one).map(String::from).collect();
            for kind in ["pid", "pid_for_children"] {
                let link = fs::read_link(format!("/proc/{thread}/ns/{kind}"));
                lines.push(format!("{kind}: {:?}", link.map_err(|err| err.to_string())));
            }
            all.push((format!("the numbers of {thread}"), lines.join("\n")));
        }
        let mounts = fs::read_to_string(format!("/proc/{pid}/mountinfo"));
        let mounts = mounts.unwrap_or_else(|err| err.to_string());
        all.push((format!("the mounts of {pid}"), mounts));
    }
    all
}

/// Somebody who looks at what they have whenever whoever made them asks through
/// a pipe. A signal would not do: the first process of a namespace has no
/// parent there to answer.
struct Asked {
    turn: Turn,
    pid: Pid,
}

impl Asked {
    /// One that gets itself something in `begin`, and looks at it with what
    /// that returns whenever it is asked.
    fn new<L: FnMut()>(begin: impl FnOnce() -> L) -> Self {
        let (turn, asks) = turns();
        let pid = sys::spawn(|| {
            let mut look = begin();
            asks.give();
            loop {
                asks.take();
                look();
                asks.give();
            }
        });
        turn.take();
        Self { turn, pid }
    }

    fn look(&self) {
        self.turn.pass();
    }
}

/// Has one such as the first process of a new PID namespace, where it has
/// mounts of its own and sees that namespace in `/proc`.
fn within<L: FnMut()>(begin: impl FnOnce() -> L) -> impl FnMut() {
    let first = first_with(0, "", begin);
    move || first.look()
}

/// The same, in new namespaces of the kinds `flags` too, and with these
/// `options` for its `/proc`.
fn first_with<L: FnMut()>(flags: u64, options: &str, begin: impl FnOnce() -> L) -> Asked {
    must(unshare(CLONE_NEWPID | flags), "a PID namespace");
    if flags & CLONE_NEWUSER != 0 {
        map_to_root(0, 0);
    }
    Asked::new(|| {
        must(unshare(CLONE_NEWNS), "mounts of its own");
        mount("none", "/", "", MS_PRIVATE | MS_REC, "");
        mount("proc", "/proc", "proc", NOSUID | NODEV | NOEXEC, options);
        begin()
    })
}

fn own(which: Sys) -> Pid {
    must(call(which, []), "an id") as Pid
}

/// The numbers in the line `name` of the status of `process`.
fn line(process: impl ToString, name: &str) -> Vec<Pid> {
    let status = get(&process.to_string(), "status");
    let line = status.lines().find_map(|line| line.strip_prefix(name));
    let numbers = line.unwrap_or_default().split_whitespace();
    numbers.filter_map(|number| number.parse().ok()).collect()
}

/// Whoever `/proc` shows.
fn everybody() -> Vec<Pid> {
    let names = names("/proc").into_iter();
    let numbers: BTreeSet<Pid> = names
        .filter_map(|name| name.to_str()?.parse().ok())
        .collect();
    numbers.into_iter().collect()
}

/// The number that a new process gets, which does not stay.
fn passing() -> Pid {
    let child = sys::spawn(|| 0);
    expect(sys::wait(child), 0, "one that passes");
    child
}

/// Has three namespaces, one within another, each with a number for whoever is
/// further in. Root of the second one is nobody in particular outside.
fn levels() -> impl FnMut() {
    let first = first_with(0, "", || {
        let second = first_with(CLONE_NEWUSER, "", || {
            let third = first_with(0, "", || {
                let mut last = own(Sys::getpid);
                move || {
                    is_first(1);
                    let next = passing();
                    expect(next, last + 1, "the next number in the third");
                    last = next;
                }
            });
            move || {
                is_first(2);
                expect(line(third.pid, "NSpid:"), vec![third.pid, 1], "the third");
                third.look();
            }
        });
        move || {
            is_first(3);
            let of_second = line(second.pid, "NSpid:");
            expect(of_second, vec![second.pid, 1], "the second");
            second.look();
        }
    });
    move || {
        let numbers = line(first.pid, "NSpid:");
        expect(numbers, vec![first.pid, 1], "the first");
        first.look();
    }
}

/// Looks whether the caller is the first of `count` levels, who sees one
/// process of each further in, and whether nobody inside can end it.
fn is_first(count: usize) {
    expect(own(Sys::getpid), 1, "the first number");
    expect(own(Sys::getppid), 0, "a parent outside");
    expect(
        line("self", "NSpid:"),
        vec![1],
        "its numbers in its own /proc",
    );
    expect(everybody().len(), count, "how many it sees");
    must(call(Sys::kill, [1, SIGKILL as u64]), "a signal from inside");
}

/// Is the first process of a namespace with all that may be left in one: a
/// session whose leader is gone, one that ended and that nobody waits for,
/// somebody who loses its parent, and a thread that waits for a child.
fn society() -> impl FnMut() {
    const STATUS: i32 = 4;
    // The leader ends before its child does.
    let leader = sys::spawn(|| {
        expect(own(Sys::setsid), own(Sys::getpid), "a session");
        sys::spawn(pause);
        0
    });
    expect(sys::wait(leader), 0, "the end of the leader");
    let member = leader + 1;
    let zombie = sys::spawn(|| STATUS);
    let orphans = [Orphan::new(false), Orphan::new(true)];
    let mut orphans = orphans.map(Some);
    let mut waiting = Waiting::new();
    let mut round = 0;
    move || {
        for name in ["NSsid:", "NSpgid:"] {
            expect(
                line(member, name),
                vec![leader],
                "a session without a leader",
            );
        }
        let signal = call(Sys::kill, [leader as u64, 0]);
        expect(signal, Err(ESRCH), "a leader that is gone");
        // Its number is still taken, as one of a session.
        expect(numbered(leader), Err(EEXIST), "a number that is taken");
        expect(numbered(1), Err(EEXIST), "the first number");
        let free = 1000 + round;
        expect(numbered(free), Ok(free), "a number that is free");
        for orphan in &orphans {
            orphan.as_ref().inspect(|orphan| orphan.look());
        }
        if round == 2 {
            for orphan in &mut orphans {
                orphan.take().inspect(Orphan::loses_its_parent);
            }
        }
        waiting.is_over();
        waiting = Waiting::new();
        if round == KERNELS as Pid {
            let mut status = 0;
            let args = [u64::MAX, &raw mut status as u64, 1, 0];
            expect(call(Sys::wait4, args), Ok(zombie as u64), "the zombie");
            expect(status, STATUS << 8, "its status");
        } else {
            let state = get(&zombie.to_string(), "status");
            expect(
                state.contains("State: Z"),
                true,
                "one that nobody waits for",
            );
        }
        round += 1;
    }
}

/// `fork` with this `number` for the child, which ends at once.
fn numbered(number: Pid) -> Result<Pid, i32> {
    let args = CloneArgs {
        set_tid: &raw const number as u64,
        set_tid_size: 1,
        ..CloneArgs::fork()
    };
    let child = clone3(&args, || 0)?;
    expect(sys::wait(child), 0, "one with a number that somebody chose");
    Ok(child)
}

/// A child of `parent`, which is a child of `above`.
struct Orphan {
    above: Pid,
    parent: Pid,
    child: Pid,
}

impl Orphan {
    /// `above` takes orphans itself, or is the first process and need not.
    fn new(is_subreaper: bool) -> Self {
        let family = || {
            let parent = sys::spawn(|| {
                sys::spawn(pause);
                pause()
            });
            (own(Sys::getpid), parent)
        };
        let (above, parent) = match is_subreaper {
            false => family(),
            true => {
                let above = sys::spawn(|| {
                    must(call(Sys::prctl, [PR_SET_CHILD_SUBREAPER, 1]), "prctl");
                    family();
                    pause()
                });
                (above, child_of(above))
            }
        };
        Self {
            above,
            parent,
            child: child_of(parent),
        }
    }

    fn look(&self) {
        for (child, parent) in [(self.parent, self.above), (self.child, self.parent)] {
            expect(line(child, "PPid:"), vec![parent], "a parent");
        }
    }

    /// Whoever is next above it takes it.
    fn loses_its_parent(&self) {
        let Self {
            above,
            parent,
            child,
        } = *self;
        must(call(Sys::kill, [parent as u64, SIGKILL as u64]), "kill");
        if above == own(Sys::getpid) {
            expect(sys::term_signal(sys::wait(parent)), Some(9), "its end");
        }
        until("somebody who takes an orphan", || {
            line(child, "PPid:") == [above]
        });
    }
}

/// The one child that `parent` is about to have.
fn child_of(parent: Pid) -> Pid {
    let mut child = None;
    until("a child", || {
        let mut all = everybody().into_iter();
        child = all.find(|&one| line(one, "PPid:") == [parent]);
        child.is_some()
    });
    child.unwrap_or_default()
}

/// A thread that waits for a child, in `wait4` or in `waitid`.
struct Waiting {
    child: Pid,
    ended: Receiver<Pid>,
}

impl Waiting {
    fn new() -> Self {
        const WEXITED: u64 = 4;
        const P_PID: u64 = 1;
        let child = sys::spawn(pause);
        let (tells, ended) = channel();
        thread::spawn(move || {
            let mut info = [0; 32];
            let args = [P_PID, child as u64, info.as_mut_ptr() as u64, WEXITED, 0];
            let told = match child % 2 {
                0 => call(Sys::wait4, [child as u64, 0, 0, 0]).map(|pid| pid as Pid),
                _ => call(Sys::waitid, args).map(|_| info[4]),
            };
            must(tells.send(must(told, "a wait")), "who ended");
        });
        Self { child, ended }
    }

    fn is_over(&self) {
        let end = [self.child as u64, SIGKILL as u64];
        must(call(Sys::kill, end), "kill");
        let ended = must(self.ended.recv_timeout(PATIENCE), "the end of a child");
        expect(ended, self.child, "who ended");
    }
}

/// Has a namespace whose first process ends under the second kernel, and
/// everybody in there with it. A thread sleeps at the pidfd of one of them. The
/// file of the namespace stays open, and nobody can start in there any more.
fn ends() -> impl FnMut() {
    let (watches, watched) = channel();
    let (tells, told) = channel();
    // After `unshare` this process can start no thread.
    thread::spawn(move || {
        let pidfd = must(watched.recv(), "a pidfd");
        let events = poll(pidfd, POLLIN, PATIENCE * 100);
        must(tells.send(events), "an end");
    });
    must(unshare(CLONE_NEWPID), "a PID namespace");
    let first = sys::spawn(|| {
        sys::spawn(pause);
        pause()
    });
    let second = child_of(first);
    let path = format!("/proc/{first}/ns/pid");
    let file = must(File::open(&path), &path);
    let inode = must(file.metadata(), &path).ino();
    let [of_first, of_second] = [first, second].map(|pid| must(pidfd_open(pid, 0), "pidfd_open"));
    must(watches.send(of_second), "the thread");
    let mut round = 0;
    move || {
        expect(must(file.metadata(), &path).ino(), inode, "its number");
        let has_ended = round > 2;
        for pidfd in [of_first, of_second] {
            expect(ready(pidfd, POLLIN) & POLLIN != 0, has_ended, "an end");
        }
        if round == 2 {
            put_down(first);
            let events = must(told.recv_timeout(PATIENCE), "that the thread wakes");
            expect(events & POLLIN, POLLIN, "what it wakes for");
        }
        if has_ended {
            // It still has that one for its children.
            let child = call(Sys::clone, [sys::SIGCHLD as u64, 0, 0, 0, 0]);
            expect(child, Err(ENOMEM), "a child where nobody can be");
        }
        round += 1;
    }
}

/// A thread that makes a child whenever it is asked, and says which number that
/// has here and in its own namespace.
struct Parent {
    asks: Sender<()>,
    made: Receiver<Result<(Pid, Pid), i32>>,
}

impl Parent {
    /// Its children go where `enter` has them go.
    fn new(enter: impl FnOnce() + Send + 'static) -> Self {
        let (asks, asked) = channel();
        let (tells, made) = channel();
        thread::spawn(move || {
            enter();
            let (from_child, to_parent) = sys::pipe_pair();
            for () in asked {
                let made = clone3(&CloneArgs::fork(), || {
                    let own = own(Sys::getpid).to_ne_bytes();
                    must(sys::write_all(to_parent, &own), "its number");
                    0
                });
                let made = made.map(|child| {
                    // This gives the number that the parent knows it by.
                    expect(sys::wait(child), 0, "a child elsewhere");
                    let mut number = [0u8; 4];
                    // SAFETY: there is room for the bytes.
                    let len = unsafe { sys::read(from_child, number.as_mut_ptr().cast(), 4) };
                    expect(len, 4, "a number");
                    (child, Pid::from_ne_bytes(number))
                });
                must(tells.send(made), "a child");
            }
        });
        Self { asks, made }
    }

    fn makes(&self) -> Result<(Pid, Pid), i32> {
        must(self.asks.send(()), "a thread that is gone");
        must(self.made.recv(), "a thread that is gone")
    }
}

/// Has threads whose children go to different namespaces: where somebody is,
/// where nobody has been yet, and where nobody can be any more.
fn elsewhere() -> impl FnMut() {
    let (tells, told) = channel();
    let maker = thread::spawn(move || {
        must(unshare(CLONE_NEWPID), "a PID namespace");
        must(tells.send(sys::spawn(pause)), "its first process");
    });
    let first = must(told.recv(), "the first process of a namespace");
    must(maker.join().map_err(|_| "it failed"), "the thread");
    let there = Parent::new(move || {
        let path = format!("/proc/{first}/ns/pid");
        must(namespaces::enter(&path, CLONE_NEWPID), "setns");
    });
    let new = Parent::new(|| {
        must(unshare(CLONE_NEWPID), "a PID namespace");
    });
    let closed = Parent::new(|| {
        must(unshare(CLONE_NEWPID), "a PID namespace");
        passing();
    });
    let mut last = 1;
    let mut round = 0;
    move || {
        let (here, number) = must(there.makes(), "a child where somebody is");
        expect(number, last + 1, "the next number there");
        expect(here > number, true, "its number here");
        last = number;
        expect(closed.makes(), Err(ENOMEM), "a child where nobody can be");
        if round == 3 {
            let (_, number) = must(new.makes(), "the first child");
            expect(number, 1, "the first number");
        } else if round > 3 {
            expect(new.makes(), Err(ENOMEM), "one after the first has ended");
        }
        round += 1;
    }
}

/// Has the ends of a pair of sockets that somebody made in a namespace and sent
/// messages to before it ended. One end is there and another here, and whoever
/// asks gets the number that they would know that one by.
fn messages() -> impl FnMut() {
    let [gives, takes] = pair(SOCK_STREAM);
    let taken = |from: &OwnedFd| {
        let (_, _, mut files) = receive_files(from, &mut [0], 24, 0);
        files.pop().expect("a socket")
    };
    let inside = must(takes.try_clone(), "a copy");
    let first = first_with(0, "", move || {
        let maker = sys::spawn(|| {
            let (one, other) = ucred::pair();
            for _ in 0..=KERNELS {
                must(ucred::send(&one, None), "a message");
            }
            send_files(&gives, b".", &[&other]);
            send_files(&gives, b".", &[&other]);
            // Without a peer nothing could wait in the other.
            send_files(&gives, b".", &[&one]);
            0
        });
        expect(sys::wait(maker), 0, "the end of the maker");
        let own = taken(&inside);
        let mut round = 0;
        move || {
            expect(ucred::peer(&own).pid, maker, "who made it, inside");
            if round % 2 == 1 {
                expect(ucred::receive(&own).pid, maker, "who sent, inside");
            }
            round += 1;
        }
    });
    let own = taken(&takes);
    let _peer = taken(&takes);
    let maker = ucred::peer(&own).pid;
    expect(maker > first.pid, true, "its number outside");
    let mut round = 0;
    move || {
        let _ = &_peer;
        first.look();
        expect(ucred::peer(&own).pid, maker, "who made it, outside");
        if round % 2 == 0 {
            expect(ucred::receive(&own).pid, maker, "who sent, outside");
        }
        round += 1;
    }
}

/// What a container covers in its `/proc`: files with an empty one, and
/// directories with an empty filesystem.
const COVERED: [&str; 5] = ["acpi", "kcore", "keys", "scsi", "timer_list"];
/// What it may only read.
const READ_ONLY: [&str; 6] = ["asound", "bus", "fs", "irq", "sys", "sysrq-trigger"];

/// Is the first process of a namespace that sees of `/proc` what a container
/// does, from which others are hidden from most users. It has the directory of
/// a process open. Outside, a mount shows the file of its namespace.
fn contained() -> impl FnMut() {
    const FILE: &str = "/tmp/of-a-container";
    let first = first_with(0, "hidepid=invisible", || {
        let there = |names: &[&str]| -> Vec<String> {
            let paths = names.iter().map(|name| format!("/proc/{name}"));
            paths
                .filter(|path| fs::exists(path).unwrap_or(false))
                .collect()
        };
        let read_only = there(&READ_ONLY);
        for path in &read_only {
            mount(path, path, "", BIND | MS_REC, "");
            let flags = BIND | REMOUNT | RDONLY | NOSUID | NODEV | NOEXEC;
            mount("none", path, "", flags, "");
        }
        let covered = there(&COVERED);
        for path in &covered {
            match must(fs::metadata(path), path).is_dir() {
                true => mount("tmpfs", path, "tmpfs", RDONLY, "size=0k"),
                false => mount(NOTHING, path, "", BIND, ""),
            }
        }
        // Or this would look at nothing.
        for path in ["/proc/sys", "/proc/sysrq-trigger"] {
            expect(read_only.iter().any(|own| own == path), true, path);
        }
        expect(covered.is_empty(), false, "that something is covered");
        let child = sys::spawn(pause);
        let path = format!("/proc/{child}");
        let directory = must(File::open(&path), &path);
        let inodes: Vec<u64> = covered.iter().map(|path| inode(path)).collect();
        move || {
            for (path, before) in covered.iter().zip(&inodes) {
                expect(inode(path), *before, "what covers something");
            }
            for path in &read_only {
                let file = match path.ends_with("sys") {
                    true => "/proc/sys/kernel/hostname",
                    false => path,
                };
                if must(fs::metadata(file), file).is_file() {
                    let written = fs::write(file, "x").err();
                    let why = written.and_then(|err| err.raw_os_error());
                    expect(why, Some(EROFS), "a write to what it may only read");
                }
            }
            let status = text("status");
            let open = [directory.as_raw_fd() as u64, at(&status), 0, 0];
            let status = must(call(Sys::openat, open), "a file of a process");
            cases::supervise::close(status as i32);
            expect(everybody(), vec![1, child], "who is there");
            // Another user sees nobody else.
            cases::identity::isolated(|| {
                let own = own(Sys::getpid);
                cases::identity::become_user(1000, 1000, &[]);
                expect(everybody(), vec![own], "who another user sees");
            });
        }
    });
    must(unshare(CLONE_NEWNS), "mounts of its own");
    must(File::create(FILE), FILE);
    let pid = first.pid.to_string();
    mount(&format!("/proc/{pid}/ns/pid"), FILE, "", BIND, "");
    move || {
        let link = namespace(&pid, "pid");
        expect(link, format!("pid:[{}]", inode(FILE)), "what a mount shows");
        first.look();
    }
}

fn inode(path: &str) -> u64 {
    must(fs::metadata(path), path).ino()
}

/// Has many namespaces with some processes each.
fn many() -> impl FnMut() {
    const NAMESPACES: usize = 20;
    const EACH: usize = 10;
    let all: Vec<Asked> = (0..NAMESPACES)
        .map(|_| {
            // Each needs a parent whose children go there and nowhere else.
            Asked::new(|| {
                within(|| {
                    let all: Vec<Pid> = (1..EACH).map(|_| sys::spawn(pause)).collect();
                    move || expect(&everybody()[1..], &all[..], "who is there")
                })
            })
        })
        .collect();
    move || all.iter().for_each(Asked::look)
}
