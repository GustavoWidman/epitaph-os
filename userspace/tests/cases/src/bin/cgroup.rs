//! The cgroup v2 hierarchy: its files, who is in which group, what may be
//! where, the notices of `cgroup.events`, and forks straight into a group.

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirEntryExt, MetadataExt, PermissionsExt};
use std::sync::atomic::Ordering;
use std::sync::mpsc;

use cases::ev;
use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect, isolated, must};
use cases::raw::*;
use cases::supervise::*;
use cases::{fail, sys};

const ERANGE: i32 = 34;
const ENODEV: i32 = 19;
const ENOTDIR: i32 = 20;
const EOPNOTSUPP: i32 = 95;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_VM: u64 = 0x100;

fn main() {
    files();
    members();
    events();
    controllers();
    shape();
    forks();
    races();
}

/// The files of `group`, which nobody looked for, have the inode numbers that
/// its listing says, and keep what they are given.
fn numbers(group: &Group) {
    let listing = fs::read_dir(group.at("")).unwrap_or_else(|err| fail(err));
    let listed: Vec<_> = listing.filter_map(Result::ok).collect();
    for entry in &listed {
        let status = || entry.metadata().unwrap_or_else(|err| fail(err)).ino();
        expect(
            (status(), status()),
            (entry.ino(), entry.ino()),
            "inode numbers",
        );
    }
    let path = group.at("cgroup.max.depth");
    let changed = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    changed.unwrap_or_else(|err| fail(err));
    let mode = || fs::metadata(&path).map_or(0, |status| status.mode() & 0o7777);
    expect(mode(), 0o600, "the mode it was given");
    let changed = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
    changed.unwrap_or_else(|err| fail(err));
}

/// `statfs` tells the hierarchy from other filesystems.
fn identified(group: &Group) {
    let (path, mut stat) = (text(&group.at("")), [0u64; 15]);
    let args = [at(&path), stat.as_mut_ptr() as u64];
    must(call(Sys::statfs, args), "statfs");
    expect(stat[7] != 0, true, "f_fsid");
}

fn files() {
    let group = Group::new("files", "");
    numbers(&group);
    identified(&group);
    let mode = |group: &Group, file: &str| {
        let path = group.at(file);
        fs::metadata(&path)
            .unwrap_or_else(|err| fail(format!("{path}: {err}")))
            .mode()
            & 0o7777
    };
    let root = Group::root();
    for (file, want) in [
        ("cgroup.controllers", 0o444),
        ("cgroup.max.depth", 0o644),
        ("cgroup.max.descendants", 0o644),
        ("cgroup.procs", 0o644),
        ("cgroup.stat", 0o444),
        ("cgroup.subtree_control", 0o644),
        ("cgroup.threads", 0o644),
    ] {
        expect(mode(&root, file), want, file);
        expect(mode(&group, file), want, file);
    }
    for (file, want) in [
        ("cgroup.events", 0o444),
        ("cgroup.freeze", 0o644),
        ("cgroup.kill", 0o200),
        ("cgroup.type", 0o644),
    ] {
        expect(root.try_read(file), Err(ENOENT), file);
        expect(mode(&group, file), want, file);
    }
    let listed = fs::read_dir(group.at("")).map_or(0, |entries| {
        entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name() == "cgroup.procs")
            .count()
    });
    expect(listed, 1, "cgroup.procs in the listing");
    expect(
        group.read("cgroup.events").as_str(),
        "populated 0\nfrozen 0\n",
        "a new group's events",
    );
    expect(group.read("cgroup.type").as_str(), "domain\n", "type");
    expect(group.read("cgroup.procs").as_str(), "", "members");
    expect(
        group.try_read("cgroup.kill"),
        Err(EINVAL),
        "reading cgroup.kill",
    );

    let errno = |result: std::io::Result<()>| result.err().and_then(|err| err.raw_os_error());
    expect(
        errno(fs::write(group.at("new"), "")),
        Some(EACCES),
        "creating a file",
    );
    expect(
        errno(fs::remove_file(group.at("cgroup.procs"))),
        Some(EPERM),
        "removing a file",
    );
    expect(
        errno(fs::remove_dir(group.at("cgroup.procs"))),
        Some(ENOTDIR),
        "rmdir of a file",
    );
    expect(
        errno(fs::create_dir(group.at("cgroup.procs"))),
        Some(EEXIST),
        "a group named like a file",
    );
    expect(
        errno(fs::rename(group.at(""), root.at("other"))),
        Some(EPERM),
        "renaming a group",
    );
    expect(
        errno(fs::create_dir(group.at("a\nb"))),
        Some(EINVAL),
        "a name of two lines",
    );
    let kinds = fs::read_to_string("/proc/filesystems").unwrap_or_default();
    expect(
        kinds.contains("nodev\tcgroup2\n"),
        true,
        "/proc/filesystems",
    );
    let table = fs::read_to_string("/proc/cgroups").unwrap_or_default();
    let pids = table
        .lines()
        .any(|line| line.starts_with("pids\t0\t") && line.ends_with("\t1"));
    expect(pids, true, "pids in /proc/cgroups");
}

fn group_of(pid: sys::Pid) -> String {
    fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_else(|err| fail(err))
}

fn members() {
    let root = Group::root();
    let group = Group::new("members", "");
    let inner = group.below("inner");
    let child = sleeper();
    expect(group_of(child), root.line(), "the group of a child");
    inner.set("cgroup.procs", child);
    expect(group_of(child), inner.line(), "the group of a moved child");
    expect(inner.processes(), vec![child], "the members of its group");
    expect(group.processes(), vec![], "the members of the one above");
    expect(
        root.processes().contains(&child),
        false,
        "still in the root",
    );
    for group in [&inner, &group] {
        let removed = fs::remove_dir(group.at(""));
        let errno = removed.err().and_then(|err| err.raw_os_error());
        expect(errno, Some(EBUSY), "rmdir of a group in use");
    }
    // What a write names.
    for (text, want) in [
        ("", Err(EINVAL)),
        ("x", Err(EINVAL)),
        ("-1", Err(EINVAL)),
        ("4000000", Err(ESRCH)),
        (&format!("{child} {child}"), Err(EINVAL)),
        (&format!(" {child}\n"), Ok(())),
    ] {
        let written = match text {
            "" => group.write("cgroup.procs", "\n"),
            text => group.write("cgroup.procs", text),
        };
        expect(written, want, &format!("writing {text:?} to cgroup.procs"));
    }
    expect(
        group_of(child),
        group.line(),
        "the group after the last write",
    );
    put_down(child);

    // One thread brings the whole process, and cannot go alone.
    let threaded = sys::spawn(|| {
        let (send, receive) = mpsc::channel();
        std::thread::spawn(move || {
            let tid = must(call(Sys::gettid, []), "gettid");
            let _ = send.send(tid);
            loop {
                std::thread::park();
            }
        });
        let tid = receive.recv().unwrap_or(0);
        let alone = group.write("cgroup.threads", tid);
        expect(alone, Err(EOPNOTSUPP), "moving one thread");
        group.set("cgroup.procs", tid);
        let pid = must(call(Sys::getpid, []), "getpid");
        expect(
            group.processes(),
            vec![pid as i32],
            "the process of a thread",
        );
        let threads = group.read("cgroup.threads");
        expect(threads.lines().count(), 2, "its threads in cgroup.threads");
        group.set("cgroup.threads", tid);
        // 0 is whoever writes.
        inner.set("cgroup.procs", 0);
        expect(
            group_of(pid as i32),
            inner.line(),
            "the group after writing 0",
        );
        0
    });
    expect(sys::wait(threaded), 0, "the threaded child");
    inner.until_event("populated", 0);

    // A zombie stays where it was, and keeps no group from going.
    let child = spawn_in(&inner, || 0);
    inner.until_event("populated", 0);
    expect(inner.processes(), vec![], "a zombie in cgroup.procs");
    group.set("cgroup.procs", child);
    expect(group_of(child), inner.line(), "the group of a zombie");
    inner.remove();
    let gone = inner.line().replace('\n', " (deleted)\n");
    expect(group_of(child), gone, "the removed group of a zombie");
    sys::wait(child);
}

fn events() {
    let group = Group::new("events", "");
    let inner = group.below("inner");
    let file = fs::File::open(group.at("cgroup.events")).unwrap_or_else(|err| fail(err));
    let fd = file.as_raw_fd();
    let read = || {
        let mut text = [0u8; 64];
        // SAFETY: plain calls into a buffer of that size.
        let len = unsafe { pread(fd, text.as_mut_ptr(), text.len(), 0) };
        String::from_utf8_lossy(&text[..len.max(0) as usize]).into_owned()
    };
    let ready_now = POLLIN | POLLOUT;
    let all = ready_now | POLLPRI;
    expect(ready(fd, all), all | POLLERR, "a file nobody read yet");
    read();
    expect(ready(fd, all), ready_now, "a file read since it changed");

    let epoll = ev::must(unsafe { ev::epoll_create1(0) } as isize, "epoll_create1") as i32;
    ev::epoll_add(epoll, fd, POLLPRI | ev::EPOLLET, 7);
    ev::epoll_events(epoll, 0);
    let child = spawn_in(&inner, || loop {
        std::thread::park();
    });
    expect(
        poll(fd, POLLPRI, PATIENCE),
        POLLPRI | POLLERR,
        "populated from below",
    );
    expect(ev::epoll_events(epoll, 1000).len(), 1, "epoll after that");
    expect(read().as_str(), "populated 1\nfrozen 0\n", "events then");
    expect(ready(fd, POLLPRI), 0, "after reading that");
    expect(
        ev::epoll_events(epoll, 0).len(),
        0,
        "epoll after reading that",
    );
    // Who comes and goes while another stays changes nothing.
    put_down(spawn_in(&group, || 0));
    expect(
        ready(fd, POLLPRI),
        0,
        "after a second process came and went",
    );
    put_down(child);
    expect(
        poll(fd, POLLPRI, PATIENCE),
        POLLPRI | POLLERR,
        "empty again",
    );
    expect(read().as_str(), "populated 0\nfrozen 0\n", "events then");

    inner.remove();
    group.remove();
    expect(read_errno(&file), Some(ENODEV), "events of a removed group");
    expect(
        ready(fd, POLLPRI),
        POLLPRI | POLLERR,
        "readiness of a removed group",
    );
}

fn read_errno(file: &fs::File) -> Option<i32> {
    let mut byte = [0u8];
    // SAFETY: plain call into a buffer of that size.
    let read = unsafe { pread(file.as_raw_fd(), byte.as_mut_ptr(), 1, 0) };
    (read < 0).then(sys::errno)
}

extern "C" {
    fn pread(fd: i32, buf: *mut u8, count: usize, offset: i64) -> isize;
}

/// Which groups may have processes, and which give their children what.
fn controllers() {
    let group = Group::new("controllers", "+pids");
    let inner = group.below("inner");
    let list = |group: &Group, file: &str| group.read(file).trim_end().to_string();
    expect(list(&group, "cgroup.controllers").as_str(), "pids", "given");
    expect(
        list(&inner, "cgroup.controllers").as_str(),
        "",
        "not given on",
    );
    expect(inner.try_read("pids.max"), Err(ENOENT), "a file not given");
    let file = "cgroup.subtree_control";
    expect(
        inner.write(file, "+pids"),
        Err(ENOENT),
        "giving what it lacks",
    );
    expect(group.write(file, "pids"), Err(EINVAL), "neither + nor -");
    expect(
        group.write(file, "+nothing"),
        Err(EINVAL),
        "no such controller",
    );
    group.set(file, "+pids");
    expect(list(&group, file).as_str(), "pids", "given on");
    expect(inner.read("pids.max").as_str(), "max\n", "a file given");
    inner.set(file, "+pids");
    expect(
        group.write(file, "-pids"),
        Err(EBUSY),
        "taking what is in use",
    );
    inner.set(file, "-pids");
    let held = fs::File::open(inner.at("pids.max")).unwrap_or_else(|err| fail(err));
    group.set(file, "-pids");
    expect(inner.try_read("pids.max"), Err(ENOENT), "a file taken back");
    expect(read_errno(&held), Some(ENODEV), "a file open since before");

    // Processes are in the leaves: below a group that has some itself and
    // shares its threads, nothing may be.
    group.set(file, "+pids");
    let child = sleeper();
    inner.set("cgroup.procs", child);
    expect(
        group.write("cgroup.procs", 0),
        Err(EBUSY),
        "an inner group with processes below",
    );
    inner.set(file, "+pids");
    let leaf = inner.below("leaf");
    expect(
        inner.read("cgroup.type").as_str(),
        "domain threaded\n",
        "type of a parent with processes",
    );
    expect(
        leaf.read("cgroup.type").as_str(),
        "domain invalid\n",
        "type of its child",
    );
    expect(
        leaf.write("cgroup.procs", child),
        Err(EOPNOTSUPP),
        "entering it",
    );
    put_down(child);
    inner.until_event("populated", 0);
    expect(
        leaf.read("cgroup.type").as_str(),
        "domain\n",
        "type once it has none",
    );
}

/// `cgroup.max.depth`, `cgroup.max.descendants` and `cgroup.stat`.
fn shape() {
    let group = Group::new("shape", "");
    expect(group.read("cgroup.max.depth").as_str(), "max\n", "depth");
    for file in ["cgroup.max.depth", "cgroup.max.descendants"] {
        expect(group.write(file, "-1"), Err(ERANGE), file);
        expect(group.write(file, "x"), Err(EINVAL), file);
    }
    let make = |group: &Group, name: &str| {
        let made = fs::create_dir(group.at(name));
        made.err().and_then(|err| err.raw_os_error())
    };
    group.set("cgroup.max.depth", 1);
    let a = group.below("a");
    expect(make(&a, "b"), Some(EAGAIN), "a group too deep");
    group.set("cgroup.max.depth", "max");
    group.set("cgroup.max.descendants", 2);
    let b = a.below("b");
    expect(make(&b, "c"), Some(EAGAIN), "a group too many");
    expect(make(&group, "c"), Some(EAGAIN), "a group too many");
    expect(
        group.number("cgroup.stat", "nr_descendants "),
        2,
        "descendants",
    );
    let links = fs::metadata(group.at("")).map_or(0, |meta| meta.nlink());
    expect(links, 3, "the links of a group with one below");
}

/// `CLONE_INTO_CGROUP`.
fn forks() {
    let group = Group::new("forks", "+pids");
    let inner = group.below("inner");
    let directory = inner.open();
    let into = |fd: i32| CloneArgs {
        flags: CLONE_INTO_CGROUP,
        cgroup: fd as u64,
        ..CloneArgs::fork()
    };
    let child = must(
        clone3(&into(directory.as_raw_fd()), || {
            let own = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
            i32::from(own != inner.line())
        }),
        "clone3 into a group",
    );
    expect(sys::wait(child), 0, "the child's group");
    inner.until_event("populated", 0);
    // A fork leaves its child where it is itself.
    let child = spawn_in(&inner, || {
        sys::wait(sys::spawn(|| {
            i32::from(group_of(std::process::id() as i32) != inner.line())
        }))
    });
    expect(sys::wait(child), 0, "the grandchild's group");

    let refused = |fd: i32, want: i32, what: &str| match clone3(&into(fd), || 0) {
        Err(errno) if errno == want => {}
        got => fail(format!("{what} gave {got:?}, not {want}")),
    };
    refused(-1, EINVAL, "clone3 into descriptor -1");
    refused(999, EBADF, "clone3 into no descriptor");
    let tmp = fs::File::open("/tmp").unwrap_or_else(|err| fail(err));
    refused(tmp.as_raw_fd(), EBADF, "clone3 into /tmp");
    let file = fs::File::open(inner.at("cgroup.procs")).unwrap_or_else(|err| fail(err));
    refused(file.as_raw_fd(), EBADF, "clone3 into a file of a group");
    group.set("cgroup.subtree_control", "+pids");
    inner.set("pids.max", 0);
    refused(directory.as_raw_fd(), EAGAIN, "clone3 into a full group");
    inner.set("pids.max", "max");
    let child = sleeper();
    inner.set("cgroup.procs", child);
    let parent = group.open();
    refused(parent.as_raw_fd(), EBUSY, "clone3 into an inner group");
    put_down(child);
    let thread = CloneArgs {
        flags: CLONE_INTO_CGROUP | CLONE_THREAD | CLONE_SIGHAND | CLONE_VM,
        exit_signal: 0,
        ..into(directory.as_raw_fd())
    };
    let size = size_of::<CloneArgs>() as u64;
    let apart = call(Sys::clone3, [&thread as *const CloneArgs as u64, size]);
    expect(apart, Err(EOPNOTSUPP), "a thread in another group");
    let short = into(directory.as_raw_fd());
    let cut = call(Sys::clone3, [&short as *const CloneArgs as u64, size - 8]);
    expect(
        cut,
        Err(EINVAL),
        "clone3 whose arguments end before the group",
    );
    isolated(|| {
        become_user(1000, 1000, &[]);
        refused(directory.as_raw_fd(), EACCES, "clone3 into another's group");
    });
    inner.until_event("populated", 0);
    inner.remove();
    refused(directory.as_raw_fd(), ENOENT, "clone3 into a removed group");
}

/// A process that forks, starts threads and ends them all the time moves
/// back and forth, and everything it started stays counted once.
fn races() {
    let group = Group::new("races", "+pids");
    group.set("cgroup.subtree_control", "+pids");
    let (a, b) = (group.below("a"), group.below("b"));
    let [rounds, over] = shared::<2>();
    let busy = spawn_in(&a, || loop {
        if over.load(Ordering::Relaxed) == 1 {
            return 0;
        }
        let threads: Vec<_> = (0..2).map(|_| std::thread::spawn(|| ())).collect();
        sys::wait(sys::spawn(|| 0));
        for thread in threads {
            let _ = thread.join();
        }
        rounds.fetch_add(1, Ordering::Relaxed);
    });
    let mut moves = 0;
    while rounds.load(Ordering::Relaxed) < 40 || moves < 100 {
        let to = if moves % 2 == 0 { &b } else { &a };
        to.set("cgroup.procs", busy);
        moves += 1;
    }
    // A thread counts for a moment more after somebody joined it.
    let settled = || (1..=4).contains(&group.number("pids.current", ""));
    until("no more tasks than the process has", settled);
    over.store(1, Ordering::Relaxed);
    expect(sys::wait(busy), 0, "the process that moved");
    for group in [&a, &b, &group] {
        group.until_event("populated", 0);
        let left = || group.number("pids.current", "") == 0;
        until("every task given back", left);
    }
}
