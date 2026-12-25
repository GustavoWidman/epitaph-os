//! fanotify: what the events of each kind of group say, marks on files,
//! mounts and filesystems, what they ignore, who did it, what a group without
//! privileges is told, the limits, and what the calls refuse.

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use cases::fanotify::*;
use cases::handles::Handle;
use cases::identity::{become_user, expect, isolated, must, GROUP, USER};
use cases::ipc::with_limit;
use cases::memory::free;
use cases::namespaces::{
    inside, map_to_root, mount, turns, umount, unshare, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER,
    MS_BIND, MS_PRIVATE, MS_REC,
};
use cases::raw::{at, call, text, Sys, CWD};
use cases::supervise::{ready, POLLIN};
use cases::turns::is_epitaph;
use cases::watches::{Inotify, IN_ALL_EVENTS};
use cases::{fail, sys};

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EBADF: i32 = 9;
const EAGAIN: i32 = 11;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
const EINVAL: i32 = 22;
const EMFILE: i32 = 24;
const ENOTTY: i32 = 25;
const ENOSPC: i32 = 28;
const EOPNOTSUPP: i32 = 95;

const PR_SET_DUMPABLE: u64 = 4;

const DIR: &str = "/tmp/fanotify";
const OTHER: &str = "/tmp/fanotify_other";

/// What happens to the entries of a directory.
const OF_ENTRIES: u64 = FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO;

fn main() {
    inside(0, || {
        for dir in [DIR, OTHER] {
            let _ = fs::create_dir(dir);
            must(mount("tmpfs", dir, "tmpfs", 0), "a tmpfs");
        }
        refused_groups();
        refused_marks();
        descriptors();
        names();
        renames();
        opened_to_run();
        mounts();
        overlaid();
        ignored();
        who();
        unread();
        reading();
        limits();
        unprivileged();
        in_a_container();
        shown_in_proc();
        races();
        for dir in [DIR, OTHER] {
            must(umount(dir, 0), "unmount the tmpfs");
            fs::remove_dir(dir).unwrap();
        }
    });
}

fn path(name: &str) -> String {
    format!("{DIR}/{name}")
}

fn touch(name: &str) -> String {
    let path = path(name);
    drop(File::create(&path).unwrap());
    path
}

fn handle(path: &str) -> Handle {
    must(Handle::of(path, 0), "a handle").0
}

/// Checks what `group` has for its readers, as [`shown`] writes it.
fn heard(group: &Fanotify, known: &[(&str, Handle)], want: &[&str], what: &str) {
    let got = shown(&group.events(), known);
    if got != want.join("\n") {
        fail(format!(
            "{what} told:\n{got}\nand not:\n{}",
            want.join("\n")
        ));
    }
}

fn refused_groups() {
    const O_RDWR: u64 = 2;
    const O_ACCMODE: u64 = 3;
    const O_CREAT: u64 = 0o100;
    let known = [
        (0, 0, Ok(())),
        (0, O_RDWR, Ok(())),
        (0, O_ACCMODE, Err(EINVAL)),
        (0, O_CREAT, Err(EINVAL)),
        (0x1_0000, 0, Err(EINVAL)),
        (0xc, 0, Err(EINVAL)),
        (FAN_REPORT_NAME, 0, Err(EINVAL)),
        (FAN_REPORT_TARGET_FID, 0, Err(EINVAL)),
        (BY_NAME | FAN_REPORT_TARGET_FID, 0, Err(EINVAL)),
        (BY_ALL, 0, Ok(())),
        (FAN_CLASS_CONTENT | FAN_REPORT_FID, 0, Err(EINVAL)),
        (FAN_REPORT_PIDFD | FAN_REPORT_FID, 0, Ok(())),
    ];
    for (flags, file_flags, want) in known {
        let got = Fanotify::try_open(flags, file_flags).map(|_| ());
        expect(got, want, &format!("a group {flags:#x} {file_flags:#x}"));
    }
}

/// The flags of a group, those of a mark, its mask, the file and the outcome.
type Mark<'a> = (u32, u32, u64, &'a str, Result<(), i32>);

fn refused_marks() {
    const FD: u32 = 0;
    let dir = path("refused");
    fs::create_dir(&dir).unwrap();
    let file = touch("refused/file");
    let (add, remove, flush) = (FAN_MARK_ADD, FAN_MARK_REMOVE, FAN_MARK_FLUSH);
    let ignore = FAN_MARK_IGNORE;
    let both = FAN_MARK_IGNORE | FAN_MARK_IGNORED_MASK;
    let filesystem = add | FAN_MARK_FILESYSTEM;
    let cases: &[Mark] = &[
        (FD, add, 0, &file, Err(EINVAL)),
        (FD, 0, FAN_OPEN, &file, Err(EINVAL)),
        (FD, add | remove, FAN_OPEN, &file, Err(EINVAL)),
        (FD, add | 0x1000, FAN_OPEN, &file, Err(EINVAL)),
        (FD, add, 0x8_0000, &file, Err(EINVAL)),
        (FD, add, FAN_Q_OVERFLOW, &file, Err(EINVAL)),
        (FD, add | both, FAN_OPEN, &file, Err(EINVAL)),
        (FD, flush | FAN_MARK_ONLYDIR, 0, &file, Err(EINVAL)),
        (FD, flush, 0, &file, Ok(())),
        (FD, add | FAN_MARK_ONLYDIR, FAN_OPEN, &file, Err(ENOTDIR)),
        (FD, add, FAN_OPEN, "/none", Err(ENOENT)),
        (FD, remove, FAN_OPEN, &file, Err(ENOENT)),
        // What a descriptor cannot tell.
        (FD, add, FAN_CREATE, &dir, Err(EINVAL)),
        (FD, add, FAN_ATTRIB, &file, Err(EINVAL)),
        (FD, add, FAN_DELETE_SELF, &file, Err(EINVAL)),
        (FD, add, FAN_OPEN_PERM, &file, Err(EINVAL)),
        (FAN_REPORT_FID, add, FAN_CREATE, &dir, Ok(())),
        (FAN_REPORT_FID, add, FAN_RENAME, &dir, Err(EINVAL)),
        (BY_NAME, add, FAN_RENAME, &dir, Ok(())),
        (BY_NAME, add, FAN_RENAME, &file, Err(ENOTDIR)),
        (BY_NAME, add, FAN_CREATE, &file, Ok(())),
        (BY_ALL, add, FAN_CREATE, &file, Err(ENOTDIR)),
        (BY_ALL, add, FAN_ONDIR | FAN_OPEN, &file, Err(ENOTDIR)),
        (BY_ALL, add | FAN_MARK_MOUNT, FAN_CREATE, &dir, Err(EINVAL)),
        (BY_ALL, filesystem, FAN_CREATE, &file, Ok(())),
        (
            FD,
            filesystem | FAN_MARK_EVICTABLE,
            FAN_OPEN,
            &file,
            Err(EINVAL),
        ),
        (FD, add | ignore, FAN_OPEN, &dir, Err(EISDIR)),
        (FD, add | ignore, FAN_OPEN, &file, Ok(())),
        (FD, filesystem | ignore, FAN_OPEN, &file, Err(EINVAL)),
        (BY_NAME, add, FAN_OPEN, "/proc/version", Ok(())),
        // Its files are not found by their handles.
        (BY_NAME, filesystem, FAN_OPEN, "/dev/pts", Err(EOPNOTSUPP)),
    ];
    for (flags, mark, mask, on, want) in cases {
        let group = Fanotify::open(*flags);
        let got = group.try_mark(*mark, *mask, on);
        let what = format!("a group {flags:#x}, a mark {mark:#x} for {mask:#x} on {on}");
        expect(got, *want, &what);
    }

    let group = Fanotify::open(0);
    group.mark(FAN_MARK_EVICTABLE, FAN_OPEN, &file);
    group.mark(FAN_MARK_EVICTABLE, FAN_OPEN, &file);
    group.mark(0, FAN_OPEN, &file);
    let back = group.try_mark(add | FAN_MARK_EVICTABLE, FAN_OPEN, &file);
    expect(back, Err(EEXIST), "a mark that may go again");
    let surviving = FAN_MARK_IGNORE | FAN_MARK_IGNORED_SURV_MODIFY;
    group.mark(surviving, FAN_OPEN, &file);
    let weaker = group.try_mark(add | ignore, FAN_OPEN, &file);
    expect(weaker, Err(EEXIST), "a mask that would end with a write");
    let older = group.try_mark(add | FAN_MARK_IGNORED_MASK, FAN_OPEN, &file);
    expect(older, Err(EEXIST), "a mask with the older flag");

    // A directory by its descriptor, and what is no group.
    let open = File::open(&dir).unwrap();
    let mark = |fd: u64, dir: u64, path: u64| {
        call(
            Sys::fanotify_mark,
            [fd, FAN_MARK_ADD.into(), FAN_OPEN, dir, path],
        )
    };
    let on = open.as_raw_fd() as u64;
    expect(mark(group.fd as u64, on, 0), Ok(0), "a descriptor alone");
    expect(mark(on, CWD, 0), Err(EINVAL), "a mark of a directory");
    expect(mark(999, CWD, 0), Err(EBADF), "a mark of nothing");
    expect(mark(group.fd as u64, 999, 0), Err(EBADF), "one on nothing");
    fs::remove_dir_all(&dir).unwrap();
}

/// A group that gets a descriptor of each file.
fn descriptors() {
    let file = touch("file");
    fs::create_dir(path("sub")).unwrap();
    let group = Fanotify::open(0);
    let uses = FAN_OPEN | FAN_ACCESS | FAN_MODIFY | FAN_CLOSE_WRITE | FAN_CLOSE_NOWRITE;
    group.mark(0, uses, &file);
    fs::write(&file, b"data").unwrap();
    let told = format!("MODIFY CLOSE_WRITE OPEN {file}");
    heard(&group, &[], &[&told], "a write");
    expect(fs::read(&file).unwrap(), b"data".to_vec(), "the file");
    let told = format!("ACCESS CLOSE_NOWRITE OPEN {file}");
    // Nor what the reader of the events did with the descriptor.
    heard(&group, &[], &[&told], "a read");

    group.mark(0, FAN_OPEN | FAN_ONDIR | FAN_EVENT_ON_CHILD, DIR);
    fs::read_dir(DIR).unwrap().for_each(drop);
    drop(File::open(path("sub")).unwrap());
    drop(File::open(&file).unwrap());
    let want = [
        format!("OPEN {DIR}"),
        format!("OPEN {}", path("sub")),
        format!("CLOSE_NOWRITE OPEN {file}"),
    ];
    heard(&group, &[], &want.each_ref().map(|line| &**line), "opens");

    // Written through the descriptor of an event, the file is the same.
    const O_WRONLY: u64 = 1;
    let group = must(Fanotify::try_open(0, O_WRONLY), "a group that writes");
    group.mark(0, FAN_OPEN, &file);
    drop(File::open(&file).unwrap());
    let mut buffer = [0u8; 24];
    // SAFETY: the buffer has that many bytes.
    let len = unsafe { sys::read(group.fd, buffer.as_mut_ptr().cast(), 24) };
    expect(len, 24, "one event");
    let fd = i32::from_ne_bytes(buffer[16..20].try_into().unwrap());
    must(sys::write_all(fd, b"DA"), "write to it");
    cases::supervise::close(fd);
    expect(fs::read(&file).unwrap(), b"DAta".to_vec(), "the new data");
    fs::remove_file(&file).unwrap();
    fs::remove_dir(path("sub")).unwrap();
}

/// What is told of each operation by handle and name.
fn names() {
    let all = OF_ENTRIES | FAN_OPEN | FAN_CLOSE_WRITE | FAN_ATTRIB | FAN_DELETE_SELF;
    let all = all | FAN_MOVE_SELF | FAN_ONDIR | FAN_EVENT_ON_CHILD;
    let (by_name, by_all) = (Fanotify::open(BY_NAME), Fanotify::open(BY_ALL));
    let by_file = Fanotify::open(FAN_REPORT_FID);
    for group in [&by_name, &by_all, &by_file] {
        group.mark(FAN_MARK_FILESYSTEM, all, DIR);
    }
    let check = |known: &[(&str, Handle)], wants: [&[&str]; 3], what: &str| {
        heard(&by_name, known, wants[0], &format!("{what}, by name"));
        heard(&by_all, known, wants[1], &format!("{what}, by all"));
        heard(&by_file, known, wants[2], &format!("{what}, by file"));
    };
    let mut known = vec![("dir", handle(DIR))];
    let file = touch("one");
    known.push(("one", handle(&file)));
    check(
        &known,
        [
            &["CLOSE_WRITE OPEN CREATE in:dir/one"],
            &["CLOSE_WRITE OPEN CREATE in:dir/one file:one"],
            &["CREATE file:dir", "CLOSE_WRITE OPEN file:one"],
        ],
        "a new file",
    );
    fs::set_permissions(&file, PermissionsExt::from_mode(0o600)).unwrap();
    check(
        &known,
        [
            &["ATTRIB in:dir/one"],
            &["ATTRIB in:dir/one file:one"],
            &["ATTRIB file:one"],
        ],
        "a change of mode",
    );
    fs::create_dir(path("sub")).unwrap();
    known.push(("sub", handle(&path("sub"))));
    check(
        &known,
        [
            &["CREATE ONDIR in:dir/sub"],
            &["CREATE ONDIR in:dir/sub file:sub"],
            &["CREATE ONDIR file:dir"],
        ],
        "a new directory",
    );
    fs::rename(&file, path("sub/two")).unwrap();
    check(
        &known,
        [
            // The file itself has no name in the last one.
            &["MOVED_FROM in:dir/one", "MOVED_TO in:sub/two"],
            &[
                "MOVED_FROM in:dir/one file:one",
                "MOVED_TO in:sub/two file:one",
                "MOVE_SELF file:one",
            ],
            &[
                "MOVED_FROM file:dir",
                "MOVED_TO file:sub",
                "MOVE_SELF file:one",
            ],
        ],
        "a rename",
    );
    fs::remove_file(path("sub/two")).unwrap();
    fs::remove_dir(path("sub")).unwrap();
    for (group, what) in [(&by_name, "by name"), (&by_all, "by all")] {
        let events = shown(&group.events(), &known);
        let deleted = match what {
            "by name" => "DELETE in:sub/two",
            _ => "DELETE in:sub/two file:one",
        };
        for want in [deleted, "DELETE ONDIR in:dir/sub"] {
            if !events.contains(want) {
                fail(format!("no {want} {what} in:\n{events}"));
            }
        }
    }
    let events = shown(&by_file.events(), &known);
    for want in ["DELETE_SELF file:one", "DELETE_SELF ONDIR file:sub"] {
        expect(
            events.matches(want).count(),
            1,
            &format!("{want}:\n{events}"),
        );
    }

    // The handle and the number are those that other calls give.
    let file = touch("same");
    let events = by_all.events();
    expect(events.len(), 1, "a file");
    let records = &events[0].records;
    expect(records.len(), 2, "its records");
    expect(records[0].fsid, fsid(DIR), "the filesystem");
    expect(records[1].handle, handle(&file), "the handle");
    let kinds = [records[0].kind, records[1].kind];
    expect(kinds, [2, 1], "a directory with a name, and a file");
    fs::remove_file(&file).unwrap();
}

fn renames() {
    for dir in ["from", "to"] {
        fs::create_dir(path(dir)).unwrap();
    }
    let file = touch("from/a");
    let known = [
        ("from", handle(&path("from"))),
        ("to", handle(&path("to"))),
        ("a", handle(&file)),
    ];
    let marked = |dirs: &[&str]| {
        let group = Fanotify::open(BY_NAME | FAN_REPORT_FID);
        for dir in dirs {
            group.mark(0, FAN_RENAME, &path(dir));
        }
        group
    };
    let (from, to) = (marked(&["from"]), marked(&["to"]));
    let both = marked(&["from", "to"]);
    let by_target = Fanotify::open(BY_ALL);
    by_target.mark(FAN_MARK_FILESYSTEM, FAN_RENAME, DIR);
    fs::rename(&file, path("to/b")).unwrap();
    heard(&from, &known, &["RENAME from:from/a"], "the old directory");
    heard(&to, &known, &["RENAME to:to/b"], "the new directory");
    let want = ["RENAME from:from/a to:to/b"];
    heard(&both, &known, &want, "both directories");
    let want = ["RENAME from:from/a to:to/b file:a"];
    heard(&by_target, &known, &want, "the filesystem");
    for dir in ["from", "to"] {
        fs::remove_dir_all(path(dir)).unwrap();
    }
}

fn opened_to_run() {
    let program = touch("program");
    fs::write(&program, b"\x7fELF but no more").unwrap();
    fs::set_permissions(&program, PermissionsExt::from_mode(0o755)).unwrap();
    let group = Fanotify::open(0);
    group.mark(0, FAN_OPEN_EXEC, &program);
    let both = Fanotify::open(0);
    both.mark(FAN_MARK_FILESYSTEM, FAN_OPEN | FAN_OPEN_EXEC, DIR);
    drop(File::open(&program).unwrap());
    heard(&group, &[], &[], "an open");
    heard(&both, &[], &[&format!("OPEN {program}")], "an open");
    expect(Command::new(&program).status().is_err(), true, "a program");
    let want = format!("OPEN_EXEC {program}");
    heard(&group, &[], &[&want], "a program");
    let want = format!("OPEN OPEN_EXEC {program}");
    heard(&both, &[], &[&want], "a program, both events");
    fs::remove_file(&program).unwrap();
}

/// A mark on a mount hears what goes through that mount, one on a filesystem
/// all there is.
fn mounts() {
    let file = touch("file");
    let bound = path("bound");
    fs::create_dir(&bound).unwrap();
    must(mount(DIR, &bound, "", MS_BIND), "a bind mount");
    let through = format!("{bound}/file");
    let (on_mount, on_all) = (Fanotify::open(0), Fanotify::open(0));
    on_mount.mark(FAN_MARK_MOUNT, FAN_OPEN, &through);
    on_all.mark(FAN_MARK_FILESYSTEM, FAN_OPEN, &through);
    drop(File::open(&file).unwrap());
    let told = [format!("OPEN {file}"), format!("OPEN {through}")];
    heard(&on_mount, &[], &[], "the other mount");
    heard(&on_all, &[], &[&told[0]], "the first mount");
    drop(File::open(&through).unwrap());
    heard(&on_mount, &[], &[&told[1]], "the marked mount");
    heard(&on_all, &[], &[&told[1]], "the marked mount");
    let gone = on_mount.try_mark(FAN_MARK_REMOVE | FAN_MARK_MOUNT, FAN_OPEN, &file);
    expect(gone, Err(ENOENT), "a mark on the other mount");
    must(umount(&bound, 0), "unmount it");
    drop(File::open(&file).unwrap());
    heard(&on_all, &[], &[&told[0]], "after the mount went");

    // Nothing of a filesystem that went keeps it.
    must(mount("tmpfs", &bound, "tmpfs", 0), "a tmpfs");
    drop(File::create(&through).unwrap());
    let group = Fanotify::open(FAN_REPORT_FID);
    group.mark(FAN_MARK_FILESYSTEM, FAN_OPEN, &bound);
    group.mark(0, FAN_OPEN | FAN_DELETE_SELF, &through);
    must(umount(&bound, 0), "unmount a marked filesystem");
    expect(marks_of(&group).len(), 0, "the marks after an unmount");
    fs::remove_dir(&bound).unwrap();
    fs::remove_file(&file).unwrap();
}

/// The files of an overlay have handles that tell them apart and that nobody
/// opens them by, so only files can be marked for events with handles.
fn overlaid() {
    let merged = path("merged");
    for dir in ["lower", "lower/dir", "upper", "work", "merged"] {
        fs::create_dir(path(dir)).unwrap();
    }
    touch("lower/below");
    touch("upper/above");
    let options = ["lower", "upper", "work"].map(|dir| format!("{dir}dir={}", path(dir)));
    let (kind, target, data) = (text("overlay"), text(&merged), text(&options.join(",")));
    let args = [at(&kind), at(&target), at(&kind), 0, at(&data)];
    must(call(Sys::mount, args), "an overlay");

    let group = Fanotify::open(FAN_REPORT_FID);
    let whole = group.try_mark(FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_OPEN, &merged);
    expect(whole, Err(EOPNOTSUPP), "the whole overlay by handle");
    let files = ["below", "above", "dir"];
    let known = files.map(|name| {
        let on = format!("{merged}/{name}");
        let mask = FAN_OPEN | FAN_CLOSE_NOWRITE | FAN_DELETE_SELF | FAN_ONDIR;
        group.mark(0, mask, &on);
        const AT_HANDLE_FID: u64 = 0x200;
        (name, must(Handle::of(&on, AT_HANDLE_FID), "a handle").0)
    });
    for name in files {
        drop(File::open(format!("{merged}/{name}")).unwrap());
    }
    let events = group.events();
    let want = [
        "CLOSE_NOWRITE OPEN file:below",
        "CLOSE_NOWRITE OPEN file:above",
        "CLOSE_NOWRITE OPEN ONDIR file:dir",
    ];
    expect(
        shown(&events, &known),
        want.join("\n"),
        "opens in an overlay",
    );
    expect(events[0].records[0].fsid, fsid(&merged), "the overlay");
    fs::remove_file(format!("{merged}/below")).unwrap();
    fs::remove_file(format!("{merged}/above")).unwrap();
    fs::remove_dir(format!("{merged}/dir")).unwrap();
    let want = [
        "DELETE_SELF file:below",
        "DELETE_SELF file:above",
        "DELETE_SELF ONDIR file:dir",
    ];
    heard(&group, &known, &want, "removals in an overlay");
    drop(group);
    must(umount(&merged, 0), "unmount the overlay");
    for dir in ["lower", "upper", "work", "merged"] {
        fs::remove_dir_all(path(dir)).unwrap();
    }
}

/// The lines of a group's marks in `fdinfo`.
fn marks_of(group: &Fanotify) -> Vec<String> {
    let text = fs::read_to_string(format!("/proc/self/fdinfo/{}", group.fd)).unwrap();
    let marks = text.lines().filter(|line| line.contains("mflags:"));
    marks.map(str::to_owned).collect()
}

fn ignored() {
    let (loud, quiet) = (touch("loud"), touch("quiet"));
    let group = Fanotify::open(0);
    group.mark(FAN_MARK_FILESYSTEM, FAN_OPEN, DIR);
    group.mark(FAN_MARK_IGNORED_MASK, FAN_OPEN, &quiet);
    let open = |path: &str| drop(File::open(path).unwrap());
    open(&quiet);
    open(&loud);
    let (on_loud, on_quiet) = (format!("OPEN {loud}"), format!("OPEN {quiet}"));
    heard(&group, &[], &[&on_loud], "a file that is ignored");
    fs::write(&quiet, b"new").unwrap();
    group.events();
    open(&quiet);
    heard(&group, &[], &[&on_quiet], "a file that was written");
    let surviving = FAN_MARK_IGNORE | FAN_MARK_IGNORED_SURV_MODIFY;
    group.mark(surviving, FAN_OPEN, &quiet);
    fs::write(&quiet, b"new").unwrap();
    open(&quiet);
    heard(&group, &[], &[], "a file that is ignored for good");
    must(group.try_mark(FAN_MARK_FLUSH, 0, DIR), "a flush");
    open(&quiet);
    heard(&group, &[], &[&on_quiet], "after a flush");
    for file in [loud, quiet] {
        fs::remove_file(file).unwrap();
    }
}

/// Which process, or thread, did it, and a descriptor of it.
fn who() {
    let file = touch("file");
    let marked = |flags| {
        let group = Fanotify::open(flags);
        group.mark(0, FAN_OPEN, &file);
        group
    };
    let (by_process, by_thread) = (marked(0), marked(FAN_REPORT_TID));
    let by_pidfd = marked(FAN_REPORT_PIDFD | FAN_REPORT_FID);
    let (mine, theirs) = turns();
    let child = sys::spawn(|| {
        drop(File::open(&file).unwrap());
        theirs.pass();
        0
    });
    mine.take();
    let thread = thread::scope(|scope| {
        let thread = scope.spawn(|| {
            drop(File::open(&file).unwrap());
            must(call(Sys::gettid, []), "gettid") as i32
        });
        thread.join().unwrap()
    });
    let own = std::process::id() as i32;
    let pids = |group: &Fanotify| -> Vec<i32> {
        let events = group.events();
        events.iter().map(|event| event.pid).collect()
    };
    expect(pids(&by_process), vec![child, own], "the processes");
    expect(pids(&by_thread), vec![child, thread], "the threads");
    let events = by_pidfd.events();
    for (event, pid) in events.iter().zip([child, own]) {
        let of = event.pidfd.map(|(_, pid)| pid);
        expect(of, Some(pid), "the process of the descriptor");
        expect((event.pid, event.fd), (pid, NO_FILE), "the event");
    }
    drop(File::open(&file).unwrap());
    mine.give();
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
    by_pidfd.events();

    // One that is gone keeps its number. It has no descriptor, or since Linux
    // 7.2 one that names no process.
    let child = sys::spawn(|| {
        drop(File::open(&file).unwrap());
        0
    });
    sys::wait(child);
    let events = by_pidfd.events();
    let told: Vec<_> = events.iter().map(|it| it.pid).collect();
    expect(told, vec![child], "a process that is gone");
    let names_none = matches!(events[0].pidfd, Some((-1, 0) | (0.., -1)));
    expect(names_none, true, "no descriptor of another process");
    fs::remove_file(&file).unwrap();
}

/// An event that nobody reads keeps no process in memory that is gone. Other
/// memory comes and goes, so one group that took little will do, while those
/// before it hold on to what they took. On Linux that other memory is often
/// more than what is measured, so there it takes more groups to find one.
fn unread() {
    const MOST: u64 = 1024;
    const PROCESSES: u64 = 1000;
    let tries = if is_epitaph() { 5 } else { 30 };
    let file = touch("file");
    let (mut groups, mut costs) = (Vec::new(), Vec::new());
    while costs.last().is_none_or(|&each| each > MOST) {
        if costs.len() == tries {
            fail(format!("each process that is gone keeps {costs:?} bytes"));
        }
        let group = Fanotify::open(BY_ALL);
        group.mark(0, FAN_OPEN, &file);
        let before = free();
        for _ in 0..PROCESSES {
            let child = sys::spawn(|| {
                drop(File::open(&file).unwrap());
                0
            });
            sys::wait(child);
        }
        costs.push(before.saturating_sub(free()) * 1024 / PROCESSES);
        // It is told no more, but keeps its events.
        must(group.try_mark(FAN_MARK_FLUSH, 0, DIR), "a flush");
        groups.push(group);
    }
    for group in groups {
        expect(group.events().len() as u64, PROCESSES, "the processes");
    }
    fs::remove_file(&file).unwrap();
}

fn reading() {
    let file = touch("file");
    let group = Fanotify::open(0);
    group.mark(0, FAN_OPEN, &file);
    expect(group.read(4096), Err(EAGAIN), "nothing to read");
    expect(ready(group.fd, POLLIN), 0, "poll without events");
    drop(File::open(&file).unwrap());
    expect(ready(group.fd, POLLIN), POLLIN, "poll with one");
    const FIONREAD: u64 = 0x541b;
    let mut size = 0i32;
    let args = [group.fd as u64, FIONREAD, (&raw mut size) as u64];
    must(call(Sys::ioctl, args), "FIONREAD");
    expect(size, 24, "the bytes to read");
    let other = call(Sys::ioctl, [group.fd as u64, 0x5401, 0]);
    expect(other, Err(ENOTTY), "another ioctl");
    expect(group.read(23), Err(EINVAL), "a buffer that is too small");
    expect(
        group.read(24).map(|events| events.len()),
        Ok(1),
        "one event",
    );
    let written = sys::write_all(group.fd, b"x").map_err(|err| err.raw_os_error());
    expect(written, Err(Some(EINVAL)), "a write");

    // Without room for the descriptor the event is lost to its reader, who is
    // told why, or by the event itself.
    let with_error = Fanotify::open(FAN_REPORT_FD_ERROR);
    with_error.mark(0, FAN_OPEN, &file);
    drop(File::open(&file).unwrap());
    isolated(|| {
        const RLIMIT_NOFILE: u64 = 7;
        let limit = [64u64, 64];
        let args = [0, RLIMIT_NOFILE, limit.as_ptr() as u64, 0];
        must(call(Sys::prlimit64, args), "a limit on descriptors");
        let mut held = Vec::new();
        while let Ok(null) = File::open("/dev/null") {
            held.push(null);
        }
        let lost = group.read(4096);
        expect(lost, Err(EMFILE), "no descriptor for the file");
        let shown = with_error.read(4096).map(|events| events[0].fd);
        expect(shown, Ok(-EMFILE), "the error in the event");
    });
    expect(group.read(4096), Err(EAGAIN), "the event that was lost");

    // One that waits is woken.
    let flags = [u64::from(FAN_CLOEXEC), 0];
    let blocking = must(call(Sys::fanotify_init, flags), "a group that blocks");
    let blocking = Fanotify {
        fd: blocking as i32,
    };
    blocking.mark(0, FAN_OPEN, &file);
    thread::scope(|scope| {
        let reader = scope.spawn(|| blocking.read(4096));
        thread::sleep(std::time::Duration::from_millis(50));
        drop(File::open(&file).unwrap());
        let events = reader.join().unwrap().map(|events| events.len());
        expect(events, Ok(1), "a reader that waited");
    });
    fs::remove_file(&file).unwrap();
}

fn limits() {
    fs::create_dir(path("many")).unwrap();
    with_limit("fs/fanotify/max_queued_events", "10", || {
        let limited = Fanotify::open(BY_NAME);
        let unlimited = Fanotify::open(BY_NAME | FAN_UNLIMITED_QUEUE);
        for group in [&limited, &unlimited] {
            group.mark(0, FAN_CREATE, &path("many"));
        }
        for number in 0..20 {
            touch(&format!("many/{number}"));
        }
        let events = limited.events();
        expect(events.len(), 11, "the events of a limited group");
        let last = &events[10];
        expect(last.mask, FAN_Q_OVERFLOW, "the last of them");
        expect((last.fd, last.pid), (NO_FILE, 0), "what it shows");
        expect(unlimited.events().len(), 20, "the events of the other");
    });
    fs::remove_dir_all(path("many")).unwrap();
    let as_user = |test: &dyn Fn()| {
        isolated(|| {
            become_user(4321, 4321, &[]);
            test();
        });
    };
    with_limit("fs/fanotify/max_user_groups", "2", || {
        as_user(&|| {
            let first = Fanotify::open(FAN_REPORT_FID);
            let second = Fanotify::open(FAN_REPORT_FID);
            let third = Fanotify::try_open(FAN_REPORT_FID, 0).map(|_| ());
            expect(third, Err(EMFILE), "one group too many");
            drop(first);
            Fanotify::open(FAN_REPORT_FID);
            drop(second);
        });
    });
    with_limit("fs/fanotify/max_user_marks", "2", || {
        as_user(&|| {
            let (one, other) = (Fanotify::open(BY_NAME), Fanotify::open(BY_NAME));
            one.mark(0, FAN_OPEN, "/");
            other.mark(0, FAN_OPEN, "/");
            let third = one.try_mark(FAN_MARK_ADD, FAN_OPEN, DIR);
            expect(third, Err(ENOSPC), "one mark too many");
            one.mark(0, FAN_CREATE, "/");
            drop(other);
            one.mark(0, FAN_OPEN, DIR);
        });
    });
}

/// Who is no administrator hears by handle of the files they may read, and
/// learns of no process but their own.
fn unprivileged() {
    let (open, secret) = (touch("open"), touch("secret"));
    fs::set_permissions(&secret, PermissionsExt::from_mode(0o600)).unwrap();
    let (mine, theirs) = turns();
    let child = sys::spawn(|| {
        become_user(USER, GROUP, &[]);
        for flags in [
            0,
            FAN_CLASS_CONTENT,
            FAN_REPORT_FID | FAN_REPORT_PIDFD,
            FAN_REPORT_FID | FAN_REPORT_TID,
            FAN_REPORT_FID | FAN_UNLIMITED_QUEUE,
            FAN_REPORT_FID | FAN_UNLIMITED_MARKS,
        ] {
            let got = Fanotify::try_open(flags, 0).map(|_| ());
            expect(got, Err(EPERM), &format!("a user's group {flags:#x}"));
        }
        let group = Fanotify::open(BY_ALL);
        let mark = |flags, path: &str| group.try_mark(FAN_MARK_ADD | flags, FAN_OPEN, path);
        expect(mark(0, &secret), Err(EACCES), "an unreadable file");
        expect(mark(FAN_MARK_MOUNT, &open), Err(EPERM), "a mount");
        expect(mark(FAN_MARK_FILESYSTEM, &open), Err(EPERM), "a filesystem");
        expect(mark(0, &open), Ok(()), "a file");
        theirs.pass();
        let known = [("dir", handle(DIR)), ("open", handle(&open))];
        let events = group.events();
        let want = "OPEN in:dir/open file:open".to_owned();
        expect(shown(&events, &known), want, "root's open");
        expect((events[0].pid, events[0].fd), (0, NO_FILE), "who did that");
        drop(File::open(&open).unwrap());
        let events = group.events();
        let own = std::process::id() as i32;
        expect((events.len(), events[0].pid), (1, own), "the own open");
        0
    });
    mine.take();
    drop(File::open(&open).unwrap());
    mine.give();
    expect(sys::exit_code(sys::wait(child)), Some(0), "the user");
    for file in [open, secret] {
        fs::remove_file(file).unwrap();
    }
}

/// Root of a container is no administrator of the system: it marks what it
/// mounted itself, and sees no process of the outside. A reader that a number
/// means nothing to gets 0.
fn in_a_container() {
    let file = touch("shared");
    let (mine, theirs) = turns();
    let child = sys::spawn(|| {
        become_user(USER, GROUP, &[]);
        // `/proc/self` belongs to root for a process that changed its user.
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "dumpable");
        must(unshare(CLONE_NEWUSER | CLONE_NEWNS), "a container");
        map_to_root(USER, GROUP);
        must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
        let refused = Fanotify::try_open(0, 0).map(|_| ());
        expect(refused, Err(EPERM), "descriptors for the container's root");
        let group = Fanotify::open(BY_ALL);
        let outside = group.try_mark(FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_OPEN, &file);
        expect(outside, Err(EPERM), "a filesystem of the outside");
        group.mark(0, FAN_OPEN, &file);
        must(mount("tmpfs", OTHER, "tmpfs", 0), "its own tmpfs");
        let own = Fanotify::open(BY_ALL);
        own.mark(FAN_MARK_FILESYSTEM, FAN_CREATE, OTHER);
        drop(File::create(format!("{OTHER}/new")).unwrap());
        expect(own.events().len(), 1, "a file of its own");
        theirs.pass();
        let events = group.events();
        expect(events.len(), 1, "an open outside");
        expect((events[0].pid, events[0].fd), (0, NO_FILE), "who did that");
        0
    });
    mine.take();
    drop(File::open(&file).unwrap());
    mine.give();
    expect(sys::exit_code(sys::wait(child)), Some(0), "the container");

    let groups = [0, FAN_REPORT_TID].map(Fanotify::open);
    for group in &groups {
        group.mark(0, FAN_OPEN, &file);
    }
    isolated(|| {
        must(unshare(CLONE_NEWPID), "a PID namespace");
        drop(File::open(&file).unwrap());
        isolated(|| {
            drop(File::open(&file).unwrap());
            for group in &groups {
                let events = group.events();
                let pids: Vec<i32> = events.iter().map(|event| event.pid).collect();
                expect(pids, vec![0, 1], "a process outside, and the first inside");
            }
        });
    });
    fs::remove_file(&file).unwrap();
}

fn shown_in_proc() {
    let file = touch("file");
    let group = Fanotify::open(BY_NAME);
    group.mark(FAN_MARK_FILESYSTEM, FAN_CREATE, DIR);
    let surviving = FAN_MARK_IGNORED_MASK | FAN_MARK_IGNORED_SURV_MODIFY;
    group.mark(surviving, FAN_OPEN, &file);
    let text = fs::read_to_string(format!("/proc/self/fdinfo/{}", group.fd)).unwrap();
    let flags = BY_NAME | FAN_NONBLOCK | FAN_CLOEXEC;
    let head = format!("fanotify flags:{flags:x} event-flags:");
    expect(text.contains(&head), true, &format!("{head} in {text}"));
    let mut marks = marks_of(&group);
    marks.sort();
    let ends = [
        "mflags:40 mask:0 ignored_mask:20",
        "mflags:0 mask:8000100 ignored_mask:0",
    ];
    for (line, end) in marks.iter().zip(ends) {
        expect(line.contains(end), true, &format!("{end} in {line}"));
    }
    let starts = marks
        .iter()
        .filter_map(|line| line.split([' ', ':']).nth(1));
    let starts: Vec<&str> = starts.collect();
    expect(starts, vec!["ino", "sdev"], "what the marks are on");
    let link = fs::read_link(format!("/proc/self/fd/{}", group.fd)).unwrap();
    let name = link.to_string_lossy().into_owned();
    expect(name, "anon_inode:[fanotify]".into(), "the descriptor");
    fs::remove_file(&file).unwrap();
}

/// Groups and marks come and go while files do, and one group that stays
/// misses nothing.
fn races() {
    const ROUNDS: usize = 100;
    let done = AtomicBool::new(false);
    let steady = Fanotify::open(BY_ALL | FAN_UNLIMITED_QUEUE);
    steady.mark(
        FAN_MARK_FILESYSTEM,
        FAN_CREATE | FAN_RENAME | FAN_DELETE,
        DIR,
    );
    thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                let group = Fanotify::open(BY_NAME);
                let watch = Inotify::open();
                let all = FAN_OPEN | FAN_CREATE | FAN_DELETE_SELF | FAN_EVENT_ON_CHILD;
                group.mark(FAN_MARK_FILESYSTEM, all, DIR);
                for name in ["race0", "race1", "renamed0", "renamed1"] {
                    for flags in [0, FAN_MARK_EVICTABLE] {
                        let _ = group.try_mark(FAN_MARK_ADD | flags, all, &path(name));
                    }
                    let _ = watch.try_add(&path(name), IN_ALL_EVENTS);
                }
                group.events();
                must(group.try_mark(FAN_MARK_FLUSH, 0, DIR), "a flush");
            }
        });
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                let group = Fanotify::open(0);
                group.mark(FAN_MARK_MOUNT, FAN_OPEN | FAN_CLOSE_WRITE, DIR);
                let mut text = String::new();
                let info = format!("/proc/self/fdinfo/{}", group.fd);
                File::open(info).unwrap().read_to_string(&mut text).unwrap();
                group.events();
            }
        });
        let writers = [0, 1].map(|writer| {
            scope.spawn(move || {
                let (name, renamed) = (format!("race{writer}"), format!("renamed{writer}"));
                for _ in 0..ROUNDS {
                    drop(File::create(path(&name)).unwrap());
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
    let count = |bit: u64| events.iter().filter(|event| event.mask & bit != 0).count();
    expect(count(FAN_RENAME), 2 * ROUNDS, "renames");
    // Those of one name are merged as long as the handles are the same.
    expect(count(FAN_CREATE), 2 * ROUNDS, "creations");
    expect(count(FAN_DELETE), 2 * ROUNDS, "removals");
}
