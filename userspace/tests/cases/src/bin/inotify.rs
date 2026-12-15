//! inotify: the events of every operation on files, the flags of a watch
//! and how the events are read, what becomes of them when there are too
//! many, the limits, the watches on files that go away, and those on files
//! a kernel makes up.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect, must};
use cases::raw::{at, call, text, Sys};
use cases::supervise::{close, put_down, ready, sleeper, until, POLLIN};
use cases::watches::*;
use cases::{fail, pty, sys, watch_table};

const ENOENT: i32 = 2;
const EBADF: i32 = 9;
const EAGAIN: i32 = 11;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const ENOTDIR: i32 = 20;
const EINVAL: i32 = 22;
const EMFILE: i32 = 24;
const ENOSPC: i32 = 28;

const DIR: &str = "/tmp/inotify";

fn main() {
    let _ = fs::remove_dir_all(DIR);
    fs::create_dir(DIR).unwrap();
    watch_table::check("/tmp");
    masks();
    flags();
    reading();
    overflow();
    limits();
    going_away();
    unmounted();
    devices();
    proc_files();
    groups();
    permissions();
    races();
    fs::remove_dir_all(DIR).unwrap();
}

fn path(name: &str) -> String {
    format!("{DIR}/{name}")
}

fn touch(name: &str) {
    drop(File::create(path(name)).unwrap());
}

/// Checks what `notify` has for its readers, as [`shown`] writes it.
fn heard(notify: &Inotify, watches: &[(i32, &str)], want: &[&str], what: &str) {
    let got = shown(&notify.events(), watches);
    if got != want.join("\n") {
        fail(format!(
            "{what} told:\n{got}\nand not:\n{}",
            want.join("\n")
        ));
    }
}

/// Which masks and which calls are refused, and with what.
fn masks() {
    let notify = Inotify::open();
    let wd = notify.add(DIR, IN_OPEN);
    for (mask, want) in [
        (0, Err(EINVAL)),
        (0x1_0000, Err(EINVAL)),
        (0x1_0001, Err(EINVAL)),
        (IN_MASK_ADD, Ok(wd)),
        (IN_ONLYDIR, Ok(wd)),
        (0x2000, Ok(wd)),
        (0x8000, Ok(wd)),
        (IN_MASK_CREATE | IN_OPEN, Err(EEXIST)),
        (IN_MASK_ADD | IN_MASK_CREATE | IN_OPEN, Err(EINVAL)),
    ] {
        let what = format!("a watch with the mask {mask:#x}");
        expect(notify.try_add(DIR, mask), want, &what);
    }
    touch("file");
    let on_file = notify.try_add(&path("file"), IN_ONLYDIR | IN_OPEN);
    expect(on_file, Err(ENOTDIR), "a watch on a file with IN_ONLYDIR");
    let on_none = notify.try_add(&path("none"), IN_OPEN);
    expect(on_none, Err(ENOENT), "a watch on nothing");
    expect(notify.remove(wd + 1), Err(EINVAL), "an unknown watch");
    expect(notify.remove(wd), Ok(()), "the watch");
    expect(notify.remove(wd), Err(EINVAL), "a watch that ended");

    let dir = text(DIR);
    let add = |fd: i32| call(Sys::inotify_add_watch, [fd as u64, at(&dir), 1]);
    expect(add(0), Err(EINVAL), "a watch of another descriptor");
    expect(add(999), Err(EBADF), "a watch of no descriptor");
    let flags = call(Sys::inotify_init1, [1]);
    expect(flags, Err(EINVAL), "an unknown flag");
    let written = sys::write_all(notify.fd, b"x").map_err(|err| err.raw_os_error());
    expect(written, Err(Some(EBADF)), "a write to an instance");
}

/// What a second call on the same file changes, and the flags that say how
/// a watch hears.
fn flags() {
    touch("file");
    let notify = Inotify::open();
    let file = path("file");
    let wd = notify.add(&file, IN_OPEN);
    expect(notify.add(&file, IN_ATTRIB), wd, "the same watch");
    drop(File::open(&file).unwrap());
    heard(&notify, &[], &[], "a mask that was replaced");
    notify.add(&file, IN_OPEN | IN_MASK_ADD);
    let mode = fs::metadata(&file).unwrap().permissions();
    fs::set_permissions(&file, mode).unwrap();
    drop(File::open(&file).unwrap());
    let both = ["file: ATTRIB", "file: OPEN"];
    heard(&notify, &[(wd, "file")], &both, "a mask that was added to");

    let notify = Inotify::open();
    let once = notify.add(DIR, IN_CREATE | IN_ONESHOT);
    touch("one");
    touch("two");
    let want = ["dir: CREATE one", "dir: IGNORED"];
    heard(&notify, &[(once, "dir")], &want, "a watch for one event");
    expect(
        notify.remove(once),
        Err(EINVAL),
        "a watch for one event after it",
    );
    expect(notify.add(DIR, IN_OPEN), once + 1, "the next watch");

    let notify = Inotify::open();
    let all = IN_OPEN | IN_MODIFY | IN_DELETE | IN_CLOSE_WRITE;
    let dir = notify.add(DIR, all | IN_EXCL_UNLINK);
    let mut open = OpenOptions::new().write(true).open(path("one")).unwrap();
    fs::remove_file(path("one")).unwrap();
    open.write_all(b"x").unwrap();
    drop(open);
    let want = ["dir: OPEN one", "dir: DELETE one"];
    heard(&notify, &[(dir, "dir")], &want, "IN_EXCL_UNLINK");

    std::os::unix::fs::symlink("file", path("link")).unwrap();
    let link = notify.add(&path("link"), IN_ATTRIB | IN_DONT_FOLLOW);
    let target = notify.add(&path("link"), IN_ATTRIB);
    expect(
        link != target,
        true,
        "IN_DONT_FOLLOW watches the link itself",
    );
}

/// Reads with buffers of every size, blocked reads, and readiness.
fn reading() {
    let notify = Inotify::open();
    expect(notify.read(64), Err(EAGAIN), "a read of nothing");
    expect(
        ready(notify.fd, POLLIN),
        0,
        "readiness with nothing to read",
    );
    let dir = notify.add(DIR, IN_CREATE | IN_DELETE);
    touch("q");
    expect(ready(notify.fd, POLLIN), POLLIN, "readiness with an event");
    for size in [0, 15, 16, 31] {
        let what = format!("a read of {size} bytes");
        expect(notify.read(size), Err(EINVAL), &what);
    }
    touch(&"n".repeat(16));
    let waiting = must(pty::get(notify.fd, 0x541b), "FIONREAD");
    expect(waiting, (16 + 16) + (16 + 32), "the bytes waiting");
    let first = must(notify.read(32 + 47), "a read of one event");
    let want = "dir: CREATE q";
    expect(shown(&first, &[(dir, "dir")]), want.into(), "what fits");
    expect(notify.events().len(), 1, "the event that did not fit");

    // Two the same in a row are one, unless something came between.
    let file = path("q");
    let on_file = notify.add(&file, IN_OPEN | IN_ATTRIB);
    let open = || drop(File::open(&file).unwrap());
    open();
    open();
    let mode = fs::metadata(&file).unwrap().permissions();
    fs::set_permissions(&file, mode).unwrap();
    open();
    let want = ["q: OPEN", "q: ATTRIB", "q: OPEN"];
    heard(&notify, &[(on_file, "q")], &want, "the same event in a row");
    // What a watch heard stays when it ends.
    open();
    must(notify.remove(on_file), "end a watch");
    let want = ["q: OPEN", "q: IGNORED"];
    heard(&notify, &[(on_file, "q")], &want, "a watch that ended");

    let blocking = must(call(Sys::inotify_init1, [0]), "inotify_init1") as i32;
    let blocking = Inotify { fd: blocking };
    let dir = blocking.add(DIR, IN_CREATE);
    thread::scope(|scope| {
        let reader = scope.spawn(|| must(blocking.read(64), "a read that waits"));
        until("the reader waits", || reader_waits(&reader));
        touch("late");
        let events = reader.join().unwrap();
        let want = "dir: CREATE late".to_string();
        expect(
            shown(&events, &[(dir, "dir")]),
            want,
            "what a read waited for",
        );
    });
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", blocking.fd)).unwrap();
    let line = format!("inotify wd:{dir:x} ino:");
    let shown = info.contains(&line) && info.contains("mask:100 ");
    expect(shown, true, &format!("the watch in fdinfo, {info}"));
    let link = fs::read_link(format!("/proc/self/fd/{}", blocking.fd)).unwrap();
    expect(link == Path::new("anon_inode:inotify"), true, "its name");
}

/// Gives the reader time to block. A test that says it blocked when it has
/// not yet passes all the same.
fn reader_waits<T>(reader: &thread::ScopedJoinHandle<'_, T>) -> bool {
    thread::sleep(Duration::from_millis(20));
    !reader.is_finished()
}

const SYSCTL: &str = "/proc/sys/fs/inotify";

/// Runs `test` with the limit `name` at `value`.
fn with_limit(name: &str, value: u64, test: impl FnOnce()) {
    let path = format!("{SYSCTL}/{name}");
    let before = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{value}\n")).unwrap();
    expect(
        fs::read_to_string(&path).unwrap(),
        format!("{value}\n"),
        name,
    );
    test();
    fs::write(&path, before).unwrap();
}

/// An instance holds so many events and then one that says some are gone.
fn overflow() {
    let roomy = Inotify::open();
    roomy.add(DIR, IN_CREATE);
    with_limit("max_queued_events", 3, || {
        let notify = Inotify::open();
        let watches = [(notify.add(DIR, IN_CREATE), "dir"), (-1, "none")];
        let make = |from: u32, to: u32| (from..to).for_each(|n| touch(&format!("o{n}")));
        make(0, 6);
        let first = must(notify.read(32), "read one event");
        expect(
            shown(&first, &watches),
            "dir: CREATE o0".into(),
            "the first",
        );
        // The event that tells of the loss still takes up room.
        make(6, 8);
        let want = ["dir: CREATE o1", "dir: CREATE o2", "none: Q_OVERFLOW"];
        heard(&notify, &watches, &want, "more events than fit");
        make(8, 12);
        let want = [
            "dir: CREATE o8",
            "dir: CREATE o9",
            "dir: CREATE o10",
            "none: Q_OVERFLOW",
        ];
        heard(&notify, &watches, &want, "more events than fit again");
    });
    expect(roomy.events().len(), 12, "an instance older than the limit");
}

fn limits() {
    for (name, value) in [("max_queued_events", "-1"), ("max_user_watches", "many")] {
        let written = fs::write(format!("{SYSCTL}/{name}"), value);
        let written = written.map_err(|err| err.raw_os_error());
        expect(
            written,
            Err(Some(EINVAL)),
            &format!("{name} set to {value}"),
        );
    }
    let try_new = || call(Sys::inotify_init1, [0]).map(|fd| close(fd as i32));
    // Another user's count starts at none.
    let as_user = |test: &dyn Fn()| {
        let child = sys::spawn(|| {
            become_user(4321, 4321, &[]);
            test();
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "the other user");
    };
    with_limit("max_user_instances", 2, || {
        as_user(&|| {
            let first = Inotify::open();
            let second = Inotify::open();
            expect(try_new(), Err(EMFILE), "one instance too many");
            drop(first);
            expect(try_new(), Ok(()), "an instance after another went");
            drop(second);
        });
    });
    with_limit("max_user_watches", 2, || {
        as_user(&|| {
            let (one, other) = (Inotify::open(), Inotify::open());
            let first = one.add("/", IN_OPEN);
            other.add("/", IN_OPEN);
            let third = one.try_add("/proc", IN_OPEN);
            expect(third, Err(ENOSPC), "one watch too many");
            expect(one.add("/", IN_CREATE), first, "a watch that is there");
            drop(other);
            one.add("/proc", IN_OPEN);
        });
    });
}

/// Watches end when the last name and the last use of the file are gone.
fn going_away() {
    let notify = Inotify::open();
    fs::create_dir(path("cwd")).unwrap();
    let inside = [(notify.add(&path("cwd"), IN_ALL_EVENTS), "cwd")];
    std::env::set_current_dir(path("cwd")).unwrap();
    fs::remove_dir(path("cwd")).unwrap();
    heard(&notify, &inside, &[], "a directory that somebody is in");
    std::env::set_current_dir("/").unwrap();
    let want = ["cwd: DELETE_SELF", "cwd: IGNORED"];
    heard(&notify, &inside, &want, "a directory that everybody left");

    // Even for who did not ask about it, and the file that takes the name
    // is another one.
    touch("gone");
    let wd = notify.add(&path("gone"), IN_OPEN);
    fs::remove_file(path("gone")).unwrap();
    touch("gone");
    heard(
        &notify,
        &[(wd, "gone")],
        &["gone: IGNORED"],
        "a file that went",
    );
    expect(notify.remove(wd), Err(EINVAL), "the watch on it");
    expect(notify.add(&path("gone"), IN_OPEN), wd + 1, "a new one");

    // A watch holds on to no file once the instance is gone.
    let notify = Inotify::open();
    for n in 0..200 {
        let name = format!("many{n}");
        touch(&name);
        notify.add(&path(&name), IN_ALL_EVENTS);
    }
    drop(notify);
    for n in 0..200 {
        fs::remove_file(path(&format!("many{n}"))).unwrap();
    }
}

fn unmounted() {
    let mount = path("mount");
    fs::create_dir(&mount).unwrap();
    let (kind, target) = (text("tmpfs"), text(&mount));
    let args = [at(&kind), at(&target), at(&kind), 0, 0];
    must(call(Sys::mount, args), "mount a tmpfs");
    let file = format!("{mount}/file");
    drop(File::create(&file).unwrap());
    let (on_root, on_file) = (Inotify::open(), Inotify::open());
    let root = on_root.add(&mount, IN_OPEN);
    let wd = on_file.add(&file, IN_OPEN);
    must(call(Sys::umount2, [at(&target), 0]), "unmount it");
    let want = ["file: UNMOUNT", "file: IGNORED"];
    heard(&on_file, &[(wd, "file")], &want, "an unmount, a file");
    let want = ["root: UNMOUNT ISDIR", "root: IGNORED"];
    heard(
        &on_root,
        &[(root, "root")],
        &want,
        "an unmount, a directory",
    );
}

/// The directory of a device hears of its opening and closing only, and
/// nothing hears of `ptmx`. Terminals come and go by themselves.
fn devices() {
    let notify = Inotify::open();
    let watches = [
        (notify.add("/dev/null", IN_ALL_EVENTS), "null"),
        (notify.add("/dev", IN_ALL_EVENTS), "dev"),
        (notify.add("/dev/pts", IN_ALL_EVENTS), "pts"),
        (notify.add("/dev/ptmx", IN_ALL_EVENTS), "ptmx"),
    ];
    let mut null = OpenOptions::new().write(true).open("/dev/null").unwrap();
    null.write_all(b"x").unwrap();
    drop(null);
    let want = [
        "dev: OPEN null",
        "null: OPEN",
        "null: MODIFY",
        "dev: CLOSE_WRITE null",
        "null: CLOSE_WRITE",
    ];
    heard(&notify, &watches, &want, "/dev/null");

    let (master, slave) = pty::master();
    let name = slave.strip_prefix("/dev/pts/").unwrap();
    heard(
        &notify,
        &watches,
        &[&format!("pts: CREATE {name}")],
        "a terminal",
    );
    let watches = [
        (notify.add(&slave, IN_ALL_EVENTS), "terminal"),
        (watches[2].0, "pts"),
    ];
    const O_RDWR: u64 = 2;
    const O_NOCTTY: u64 = 0o400;
    let open = must(pty::open(&slave, O_RDWR | O_NOCTTY), "the terminal");
    must(pty::write(open, b"hi"), "write to it");
    pty::close(master);
    pty::close(open);
    let want = [
        &format!("pts: OPEN {name}"),
        "terminal: OPEN",
        "terminal: MODIFY",
        &format!("pts: DELETE {name}"),
        &format!("pts: CLOSE_WRITE {name}"),
        "terminal: CLOSE_WRITE",
        "terminal: DELETE_SELF",
        "terminal: IGNORED",
    ];
    heard(&notify, &watches, &want, "a terminal in use that went");
    let (master, slave) = pty::master();
    let wd = notify.add(&slave, IN_OPEN);
    pty::close(master);
    notify.remove(watches[1].0).unwrap();
    let ended = shown(&notify.events(), &[(wd, "terminal")]);
    let ended = ended.lines().any(|line| line == "terminal: IGNORED");
    expect(ended, true, "a watch on a terminal nobody had open");
}

/// Every lookup finds the same file in `/proc`.
fn proc_files() {
    let notify = Inotify::open();
    let uses = IN_OPEN | IN_CLOSE_NOWRITE;
    let watches = [
        (notify.add("/proc/self/stat", uses), "stat"),
        (notify.add("/proc/version", uses), "version"),
        (notify.add("/proc", uses), "proc"),
    ];
    let child = sleeper();
    fs::read(format!("/proc/{child}/stat")).unwrap();
    put_down(child);
    fs::read("/proc/self/stat").unwrap();
    fs::read("/proc/version").unwrap();
    let want = [
        "stat: OPEN",
        "stat: CLOSE_NOWRITE",
        "proc: OPEN version",
        "version: OPEN",
        "proc: CLOSE_NOWRITE version",
        "version: CLOSE_NOWRITE",
    ];
    heard(&notify, &watches, &want, "/proc");
}

/// A manager hears that a group came to have processes, froze, thawed and
/// emptied from `cgroup.events`, or from its directory.
fn groups() {
    let parent = Group::new("inotify", "");
    let group = parent.below("job");
    let file = group.at("cgroup.events");
    let (notify, above) = (Inotify::open(), Inotify::open());
    let on_file = notify.add(&file, IN_MODIFY);
    above.add(&parent.at("cgroup.events"), IN_MODIFY);
    let by_dir = Inotify::open();
    let on_dir = by_dir.add(&group.at(""), IN_MODIFY | IN_DELETE_SELF);
    let told = |key: &str, value: u64| loop {
        let events = shown(&notify.wait(), &[(on_file, "events")]);
        expect(events, "events: MODIFY".into(), "cgroup.events");
        if group.number("cgroup.events", key) == value {
            break;
        }
    };
    let child = spawn_in(&group, cases::supervise::pause);
    told("populated", 1);
    group.set("cgroup.freeze", 1);
    told("frozen", 1);
    group.set("cgroup.freeze", 0);
    told("frozen", 0);
    put_down(child);
    told("populated", 0);
    // Linux tells a moment later of what it changed at once.
    expect(above.wait().is_empty(), false, "the group above");
    let events = shown(&by_dir.wait(), &[(on_dir, "dir")]);
    let named = events
        .lines()
        .any(|line| line == "dir: MODIFY cgroup.events");
    expect(named, true, &format!("cgroup.events in {events}"));

    let above = Inotify::open();
    let dir = above.add(&parent.at(""), IN_CREATE | IN_DELETE);
    let other = parent.below("other");
    other.remove();
    let want = ["dir: CREATE ISDIR other", "dir: DELETE ISDIR other"];
    heard(&above, &[(dir, "dir")], &want, "a group that came and went");
    group.remove();
    parent.remove();
}

/// Who may read a file may watch it.
fn permissions() {
    touch("secret");
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o200);
    fs::set_permissions(path("secret"), mode).unwrap();
    let child = sys::spawn(|| {
        become_user(4321, 4321, &[]);
        let notify = Inotify::open();
        let refused = notify.try_add(&path("secret"), IN_OPEN);
        expect(refused, Err(EACCES), "a watch on an unreadable file");
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the other user");
    expect(File::open(path("secret")).is_ok(), true, "root");
}

/// Files come, change and go while others watch them, stop, and go
/// themselves. Nothing is lost for a watch that stays.
fn races() {
    const ROUNDS: usize = 150;
    let done = AtomicBool::new(false);
    let steady = Inotify::open();
    let dir = steady.add(DIR, IN_CREATE | IN_DELETE | IN_MOVED_TO);
    steady.events();
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let notify = Inotify::open();
                    for name in ["race0", "race1", "renamed0", "renamed1"] {
                        let wd = notify.try_add(&path(name), IN_ALL_EVENTS);
                        if let Ok(wd) = wd {
                            let _ = notify.remove(wd);
                            let _ = notify.try_add(&path(name), IN_ALL_EVENTS | IN_ONESHOT);
                        }
                    }
                    notify.events();
                }
            });
        }
        let writers = [0, 1].map(|writer| {
            scope.spawn(move || {
                let (name, renamed) = (format!("race{writer}"), format!("renamed{writer}"));
                for _ in 0..ROUNDS {
                    fs::write(path(&name), b"x").unwrap();
                    fs::rename(path(&name), path(&renamed)).unwrap();
                    fs::remove_file(path(&renamed)).unwrap();
                }
            })
        });
        for writer in writers {
            writer.join().unwrap();
        }
        done.store(true, Ordering::Relaxed);
    });
    let events = steady.events();
    for (event, what) in [
        (IN_CREATE, "creations"),
        (IN_MOVED_TO, "renames"),
        (IN_DELETE, "removals"),
    ] {
        let count = events
            .iter()
            .filter(|it| it.wd == dir && it.mask == event)
            .count();
        expect(count, 2 * ROUNDS, what);
    }
}
