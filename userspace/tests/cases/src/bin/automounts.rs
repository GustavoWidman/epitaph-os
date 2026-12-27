//! autofs: a directory that a daemon mounts something on once somebody goes
//! there. The test is the daemon.

use std::fs;
use std::os::unix::fs::symlink;
use std::time::Duration;

use cases::autofs::*;
use cases::identity::{become_user, expect, must};
use cases::namespaces::{
    inside, mount, mount_at, umount, unshare, CLONE_NEWNS, CLONE_NEWPID, MNT_DETACH, MS_BIND,
    MS_PRIVATE, MS_REC, MS_SHARED,
};
use cases::raw::*;
use cases::supervise::{close, poll, PATIENCE, POLLIN};
use cases::turns::is_epitaph;
use cases::uring::{enter, setup, sq, sqe, Op, Ring, Sqe};
use cases::{fail, skip, sys};

const HERE: &str = "/tmp/automounts";

const O_WRONLY: u64 = 1;
const O_CREAT: u64 = 0o100;
const O_NONBLOCK: u64 = 0o4000;
const O_PATH: u64 = 0o10000000;
const O_DIRECTORY: u64 = if cfg!(target_arch = "x86_64") {
    0o200000
} else {
    0o40000
};
const O_NOFOLLOW: u64 = if cfg!(target_arch = "x86_64") {
    0o400000
} else {
    0o100000
};

const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_NO_AUTOMOUNT: u64 = 0x800;

const RESOLVE_NO_XDEV: u64 = 1;
const RESOLVE_NO_SYMLINKS: u64 = 4;
const RESOLVE_BENEATH: u64 = 8;
const RESOLVE_CACHED: u64 = 0x20;

const IN_CREATE: u64 = 0x100;
const IN_ONLYDIR: u64 = 0x0100_0000;

fn path(name: &str) -> String {
    format!("{HERE}/{name}")
}

/// A call with the path to `name` as its argument `which`.
fn on<const N: usize>(name: &str, sys: Sys, which: usize, mut args: [u64; N]) -> Result<u64, i32> {
    let name = text(&path(name));
    args[which] = at(&name);
    call(sys, args)
}

fn stat(name: &str, flags: u64) -> Result<u64, i32> {
    let mut buffer = [0u64; 32];
    on(
        name,
        Sys::newfstatat,
        1,
        [CWD, 0, buffer.as_mut_ptr() as u64, flags],
    )
}

fn statx(name: &str, flags: u64) -> Result<u64, i32> {
    let mut buffer = [0u64; 32];
    on(
        name,
        Sys::statx,
        1,
        [CWD, 0, flags, 0x7ff, buffer.as_mut_ptr() as u64],
    )
}

fn open(name: &str, flags: u64) -> Result<u64, i32> {
    on(name, Sys::openat, 1, [CWD, 0, flags, 0o644])
}

fn openat2(name: &str, flags: u64, resolve: u64) -> Result<u64, i32> {
    let how = [flags, 0, resolve];
    on(name, Sys::openat2, 1, [CWD, 0, how.as_ptr() as u64, 24])
}

fn statfs(name: &str) -> Result<u64, i32> {
    let mut buffer = [0u64; 32];
    on(name, Sys::statfs, 0, [0, buffer.as_mut_ptr() as u64])?;
    Ok(buffer[0])
}

fn watch(name: &str, mask: u64) -> Result<u64, i32> {
    let inotify = must(call(Sys::inotify_init1, [0]), "inotify_init1");
    on(name, Sys::inotify_add_watch, 1, [inotify, 0, mask])
}

fn rename(from: &str, to: &str) -> Result<u64, i32> {
    let (from, to) = (text(&path(from)), text(&path(to)));
    call(Sys::renameat2, [CWD, at(&from), CWD, at(&to), 0])
}

/// The names in a directory, but for `.` and `..`.
fn names(name: &str) -> usize {
    must(fs::read_dir(path(name)), "a directory").count()
}

/// Which calls have something mounted, and what they get.
fn which_calls_ask(autofs: &Autofs) {
    type Call = (
        &'static str,
        bool,
        Result<(), i32>,
        fn() -> Result<u64, i32>,
    );
    let calls: &[Call] = &[
        ("stat", false, Ok(()), || stat("at", 0)),
        ("lstat", false, Ok(()), || stat("at", AT_SYMLINK_NOFOLLOW)),
        ("stat of a link", false, Ok(()), || stat("link", 0)),
        ("stat with a slash", true, Ok(()), || stat("at/", 0)),
        ("stat with a dot", true, Ok(()), || stat("at/.", 0)),
        ("stat of a name", true, Ok(()), || stat("at/file", 0)),
        ("stat by a link", true, Ok(()), || stat("link/file", 0)),
        ("stat of no name", true, Err(ENOENT), || stat("at/none", 0)),
        ("statx", true, Ok(()), || statx("at", 0)),
        ("statx of the last name", true, Ok(()), || {
            statx("at", AT_SYMLINK_NOFOLLOW)
        }),
        ("statx without", false, Ok(()), || {
            statx("at", AT_NO_AUTOMOUNT)
        }),
        ("statx further in", true, Ok(()), || {
            statx("at/dir", AT_NO_AUTOMOUNT)
        }),
        ("statfs", true, Ok(()), || statfs("at")),
        ("access", false, Ok(()), || {
            on("at", Sys::faccessat2, 1, [CWD, 0, 4, 0])
        }),
        ("chmod", false, Ok(()), || {
            on("at", Sys::fchmodat, 1, [CWD, 0, 0o755])
        }),
        ("open", true, Ok(()), || open("at", 0)),
        ("open of a link", true, Ok(()), || open("link", 0)),
        ("open of a directory", true, Ok(()), || {
            open("at", O_DIRECTORY)
        }),
        ("open of the last name", true, Ok(()), || {
            open("at", O_NOFOLLOW)
        }),
        ("open to make it", true, Err(EISDIR), || {
            open("at", O_CREAT | O_WRONLY)
        }),
        ("O_PATH", false, Ok(()), || open("at", O_PATH)),
        ("O_PATH of the last name", false, Ok(()), || {
            open("at", O_PATH | O_NOFOLLOW)
        }),
        ("O_PATH of a directory", true, Ok(()), || {
            open("at", O_PATH | O_DIRECTORY)
        }),
        ("O_PATH further in", true, Ok(()), || {
            open("at/file", O_PATH)
        }),
        ("a list", true, Ok(()), || match names("at") {
            2 => Ok(0),
            _ => Err(EIO),
        }),
        ("chdir", true, Ok(()), || on("at", Sys::chdir, 0, [0])),
        ("chroot", true, Ok(()), || on("at", Sys::chroot, 0, [0])),
        ("a program", true, Err(EACCES), || {
            on("at", Sys::execve, 0, [0, 0, 0])
        }),
        ("a watch", false, Ok(()), || watch("at", IN_CREATE)),
        ("a watch of a directory", true, Ok(()), || {
            watch("at", IN_CREATE | IN_ONLYDIR)
        }),
        ("open_tree", true, Ok(()), || {
            on("at", Sys::open_tree, 1, [CWD, 0, 0])
        }),
        ("open_tree without", false, Ok(()), || {
            on("at", Sys::open_tree, 1, [CWD, 0, AT_NO_AUTOMOUNT])
        }),
        ("the source of a bind", true, Ok(()), || {
            mount(&path("at"), &path("other"), "", MS_BIND)?;
            umount(&path("other"), MNT_DETACH)
        }),
        ("the place of a mount", false, Ok(()), || {
            mount("tmpfs", &path("at"), "tmpfs", 0)?;
            umount(&path("at"), 0)
        }),
        ("mkdir", false, Err(EEXIST), || {
            on("at", Sys::mkdirat, 1, [CWD, 0, 0o755])
        }),
        ("mkdir inside", true, Ok(()), || {
            on("at/new", Sys::mkdirat, 1, [CWD, 0, 0o755])
        }),
        ("rmdir", false, Err(EBUSY), || {
            on("at", Sys::unlinkat, 1, [CWD, 0, 0x200])
        }),
        ("rename", false, Err(EBUSY), || rename("at", "new")),
        ("rename to it", false, Err(EBUSY), || rename("other", "at")),
        ("a path on one mount", false, Err(EXDEV), || {
            openat2("at", 0, RESOLVE_NO_XDEV)
        }),
        ("a path on one mount further in", false, Err(EXDEV), || {
            openat2("at/file", 0, RESOLVE_NO_XDEV)
        }),
        ("a path without links", true, Ok(()), || {
            openat2("at/file", 0, RESOLVE_NO_SYMLINKS)
        }),
        ("a path below", true, Ok(()), || {
            must(on("", Sys::chdir, 0, [0]), "chdir");
            let (name, how) = (text("at/file"), [0, 0, RESOLVE_BENEATH]);
            call(Sys::openat2, [CWD, at(&name), how.as_ptr() as u64, 24])
        }),
        ("a path that is known", false, Err(EAGAIN), || {
            openat2("at", 0, RESOLVE_CACHED)
        }),
    ];
    for (what, asks, result, call) in calls {
        // Again with all names on the way known.
        for _ in 0..2 {
            let got = autofs.visit(call);
            expect(got, (*asks, *result), what);
        }
    }
}

/// The kinds of rings and requests, which other threads of the process make.
const RINGS: [(&str, u32, u8); 3] = [
    ("a ring", 0, 0),
    ("a worker of a ring", 0, sqe::ASYNC),
    ("the poller of a ring", setup::SQPOLL, 0),
];

/// Submits `sqe`, by a call or by the poller.
fn submit(ring: &Ring, sqe: Sqe) {
    ring.push(sqe);
    if ring.params.flags & setup::SQPOLL == 0 {
        must(ring.submit(), "submit");
    } else if ring.flags() & sq::NEED_WAKEUP != 0 {
        must(ring.enter(0, 0, enter::SQ_WAKEUP), "wake the poller");
    }
}

/// The result of one request alone.
fn run(ring: &Ring, sqe: Sqe) -> Result<u64, i32> {
    submit(ring, sqe);
    match ring.wait().res {
        error @ ..0 => Err(-error),
        result => Ok(result as u64),
    }
}

/// Opens the directory by `ring` and finds the file of the mount there.
fn open_by(ring: &Ring, flags: u8) -> Result<u64, i32> {
    let name = text(&path("at"));
    let open = Sqe::new(Op::OPENAT, 1).fd(CWD as i32).at(at(&name), 0);
    let directory = run(ring, open.with(flags))?;
    let file = text("file");
    call(Sys::openat, [directory, at(&file), 0])
}

fn statx_by(ring: &Ring, flags: u8, name: &str, how: u64) -> Result<u64, i32> {
    let name = text(&path(name));
    let mut buffer = [0u64; 32];
    let look = Sqe::new(Op::STATX, 1)
        .fd(CWD as i32)
        .at(at(&name), 0x7ff)
        .off(buffer.as_mut_ptr() as u64)
        .op_flags(how as u32);
    run(ring, look.with(flags))
}

/// A request to a ring asks as the same call does.
fn requests_of_rings(autofs: &Autofs) {
    for (what, setup, flags) in RINGS {
        let ring = || Ring::with(4, setup);
        for _ in 0..2 {
            let got = autofs.visit(|| open_by(&ring(), flags));
            expect(got, (true, Ok(())), &format!("open by {what}"));
            let got = autofs.visit(|| statx_by(&ring(), flags, "at", 0));
            expect(got, (true, Ok(())), &format!("statx by {what}"));
            let got = autofs.visit(|| statx_by(&ring(), flags, "at/file", 0));
            expect(got, (true, Ok(())), &format!("statx of a name by {what}"));
            let got = autofs.visit(|| statx_by(&ring(), flags, "at", AT_NO_AUTOMOUNT));
            expect(got, (false, Ok(())), &format!("statx without by {what}"));
        }

        // The ring goes on with other requests meanwhile.
        let (read, write) = sys::pipe_pair();
        let visitor = autofs.visitor(|| {
            let ring = ring();
            let name = text(&path("at/file"));
            let open = Sqe::new(Op::OPENAT, 1).fd(CWD as i32).at(at(&name), 0);
            submit(&ring, open.with(flags));
            submit(&ring, Sqe::nop(2));
            expect(ring.wait().user_data, 2, "the first that is over");
            must(call(Sys::write, [write as u64, at(&name), 1]), "write");
            match ring.wait().res {
                error @ ..0 => Err(-error),
                file => Ok(file as u64),
            }
        });
        let request = autofs.expect(MISSING, what);
        let mut byte = 0u8;
        if poll(read, POLLIN, PATIENCE) & POLLIN == 0 {
            fail(format!("{what} waits with the request"));
        }
        must(
            call(Sys::read, [read as u64, &raw mut byte as u64, 1]),
            "read",
        );
        autofs.fill();
        autofs.ready(&request);
        let goes_on = format!("{what} that goes on");
        expect(visitor.finish(&goes_on), Ok(()), &goes_on);
        autofs.empty();

        let failed = autofs.visitor(|| open_by(&ring(), flags));
        let request = autofs.expect(MISSING, what);
        autofs.fail(&request, EIO);
        let fails = format!("a failure by {what}");
        expect(failed.finish(&fails), Err(EIO), &fails);

        // A program that ends does not wait for its requests. On Linux it does
        // since 7.4, so there the daemon answers first.
        let leaving = autofs.visitor(|| {
            let ring = ring();
            let name = text(&path("at"));
            let open = Sqe::new(Op::OPENAT, 1).fd(CWD as i32).at(at(&name), 0);
            submit(&ring, open.with(flags));
            // Until the daemon has the request.
            let mut byte = 0u8;
            let args = [read as u64, &raw mut byte as u64, 1];
            must(call(Sys::read, args), "read");
            Ok(0)
        });
        let request = autofs.expect(MISSING, what);
        must(call(Sys::write, [write as u64, at(&text("x")), 1]), "write");
        let ends = format!("an end with {what}");
        if is_epitaph() {
            expect(leaving.finish(&ends), Ok(()), &ends);
            autofs.fail(&request, EIO);
        } else {
            autofs.fail(&request, EIO);
            expect(leaving.finish(&ends), Ok(()), &ends);
        }
        close(read);
        close(write);

        // The daemon's own go past.
        let helper = autofs.helper(|| {
            let ring = ring();
            let name = text(&path("at"));
            let open = Sqe::new(Op::OPENAT, 1).fd(CWD as i32).at(at(&name), 0);
            run(&ring, open.with(flags))
        });
        expect(
            helper.finish(what),
            Ok(()),
            &format!("the daemon by {what}"),
        );
        autofs.expect_none(what);
    }
}

/// What the kernel tells the daemon and shows of the mount.
fn what_it_tells(autofs: &Autofs) {
    let pgrp = must(call(Sys::getpgid, [0]), "getpgid");
    let shown = must(fs::read_to_string("/proc/self/mounts"), "mounts");
    let start = format!(
        "systemd-1 {} autofs rw,relatime,fd={},pgrp={pgrp},timeout=0,minproto=5,maxproto=5,\
         direct,pipe_ino=",
        autofs.path, autofs.writer
    );
    if !shown.lines().any(|line| line.starts_with(&start)) {
        fail(format!("no {start:?} in {shown}"));
    }
    expect(statfs("at"), Ok(MAGIC), "statfs by the daemon");
    let version = control(Control::Version, -1, 0, None);
    expect(version.map(|(result, ..)| result), Ok(0), "VERSION");
    let get = |what| autofs.control(what, 0).map(|argument| halves(argument).0);
    expect(get(Control::Protocol), Ok(5), "PROTOVER");
    expect(get(Control::Subprotocol), Ok(6), "PROTOSUBVER");

    let user = autofs.visitor(|| {
        become_user(1000, 100, &[]);
        stat("at/file", 0)
    });
    let request = autofs.expect(MISSING, "a user");
    let want = Request {
        kind: MISSING,
        token: request.token,
        dev: autofs.dev,
        ino: request.ino,
        uid: 1000,
        gid: 100,
        pid: user.0,
        tgid: user.0,
        // It only tells the autofs from others.
        name: request.name.clone(),
    };
    expect(&request, &want, "the request");
    autofs.fill();
    autofs.ready(&request);
    expect(user.finish("a user"), Ok(()), "a user");
    let requester = control(Control::Requester, autofs.root, 0, Some(&autofs.path));
    let owner = requester.map(|(_, _, argument)| halves(argument));
    expect(owner, Ok((1000, 100)), "REQUESTER");
    let again = autofs.control(Control::Ready, request.token.into());
    expect(again, Err(EINVAL), "an answer to nobody");
    autofs.empty();
}

/// `AUTOFS_DEV_IOCTL_ISMOUNTPOINT`, with and without an autofs.
fn mount_points(autofs: &Autofs) {
    const TMPFS: u32 = 0x0102_1994;
    const DIRECT: u64 = 2;
    let ask = |fd, kind, name: &str| {
        control(Control::IsMountPoint, fd, kind, Some(&path(name)))
            .map(|(result, _, argument)| (result, halves(argument)))
    };
    let magic = MAGIC as u32;
    expect(ask(autofs.root, 0, "at"), Ok((0, (autofs.dev, 0))), "bare");
    expect(
        ask(-1, DIRECT, "at"),
        Ok((1, (autofs.dev, magic))),
        "by type",
    );
    expect(ask(-1, DIRECT, "other"), Err(ENOENT), "no autofs");
    expect(ask(-1, 0, "at"), Ok((1, (autofs.dev, magic))), "any");
    let other = ask(-1, 0, "other").map(|(result, (_, magic))| (result, magic));
    expect(other, Ok((0, 0)), "no mount");
    autofs.fill();
    let covered = ask(autofs.root, 0, "at");
    expect(covered, Ok((1, (autofs.dev, TMPFS))), "covered");
    expect(ask(-1, DIRECT, "at"), Ok((1, (autofs.dev, magic))), "below");
    let any = ask(-1, 0, "at").map(|(result, (_, magic))| (result, magic));
    expect(any, Ok((1, TMPFS)), "the topmost");
    autofs.empty();
}

/// Only the daemon makes the calls, and only on an autofs.
fn who_may_call(autofs: &Autofs) {
    let stranger = autofs.visitor(|| autofs.control(Control::Timeout, 5));
    expect(stranger.finish("a stranger"), Err(EACCES), "a stranger");
    let user = autofs.helper(|| {
        become_user(1000, 100, &[]);
        must(control(Control::Version, -1, 0, None), "VERSION by a user");
        autofs.control(Control::Timeout, 5)
    });
    expect(user.finish("a user"), Err(EPERM), "a user");
    let plain = must(open("other", 0), "a directory") as i32;
    let wrong = control(Control::Timeout, plain, 5, None);
    expect(wrong, Err(EINVAL), "another filesystem");
    close(plain);
    let none = control(Control::Timeout, 1000, 5, None);
    expect(none, Err(EBADF), "no file");
    expect(autofs.control(Control::Timeout, 5), Ok(0), "TIMEOUT");
    expect(autofs.control(Control::Timeout, 0), Ok(5), "TIMEOUT again");
    let busy = autofs.control(Control::SetPipe, autofs.pipe as u64);
    expect(busy, Err(EBUSY), "SETPIPEFD with a daemon");
    let none = control(Control::OpenMount, -1, 1, Some(&autofs.path));
    expect(none, Err(ENOENT), "OPENMOUNT of another number");
    let pgrp = must(call(Sys::getpgid, [0]), "getpgid");
    let (pipe, writer) = sys::pipe_pair();
    let refused = [
        (format!("fd={writer},pgrp={pgrp},direct,nothing"), EINVAL),
        (format!("fd={writer},pgrp={pgrp},minproto=6,direct"), EINVAL),
        (format!("pgrp={pgrp},minproto=5,direct"), EINVAL),
        (
            format!("fd={writer},pgrp=99999999,minproto=5,direct"),
            EINVAL,
        ),
        ("fd=999,minproto=5,direct".into(), EBADF),
    ];
    for (options, errno) in refused {
        expect(mount_autofs(&path("other"), &options), Err(errno), &options);
    }
    close(pipe);
    close(writer);
}

/// The daemon's own processes see the directory as it is.
fn the_daemon_goes_past(autofs: &Autofs) {
    let look = || match (names("at"), stat("at/file", 0)) {
        (0, Err(ENOENT)) => Ok(0),
        _ => Err(EIO),
    };
    expect(look(), Ok(0), "the daemon");
    let helper = autofs.helper(look);
    expect(helper.finish("a helper"), Ok(()), "a helper");
    let visitor = autofs.visitor(|| stat("at/file", 0));
    let request = autofs.expect(MISSING, "a visitor");
    // Also while somebody else waits.
    expect(look(), Ok(0), "the daemon meanwhile");
    autofs.fill();
    autofs.ready(&request);
    expect(visitor.finish("a visitor"), Ok(()), "a visitor");
    let made = autofs.helper(|| on("at/new", Sys::mkdirat, 1, [CWD, 0, 0o755]));
    expect(made.finish("a helper"), Ok(()), "a directory on the mount");
    autofs.empty();
}

fn a_failure(autofs: &Autofs) {
    let visitors = [(); 2].map(|()| autofs.visitor(|| open("at", 0)));
    let request = autofs.expect(MISSING, "two visitors");
    visitors[1].expect_waiting("the second");
    autofs.fail(&request, ENODEV);
    for visitor in visitors {
        expect(visitor.finish("a failure"), Err(ENODEV), "a failure");
    }
    expect(autofs.visit(|| open("at", 0)), (true, Ok(())), "after it");
}

/// One request does for all who come, and a mount for none.
fn many_visitors(autofs: &Autofs) {
    let visitors = [(); 8].map(|()| autofs.visitor(|| stat("at/file", 0)));
    let looks = autofs.visitor(|| stat("at", 0));
    let request = autofs.expect(MISSING, "many visitors");
    autofs.expect_none("many visitors");
    for visitor in &visitors {
        visitor.expect_waiting("one of many");
    }
    autofs.fill();
    // It may not be ready to be seen.
    let late = autofs.visitor(|| stat("at/file", 0));
    late.expect_waiting("a late one");
    autofs.ready(&request);
    for visitor in visitors.iter().chain([&late, &looks]) {
        expect(visitor.finish("one of many"), Ok(()), "one of many");
    }
    autofs.expect_none("a mount that is there");
    autofs.empty();
}

/// Whoever waits can be killed, and the others wait on.
fn killed_visitors(autofs: &Autofs) {
    let doomed = autofs.visitor(|| stat("at/file", 0));
    let request = autofs.expect(MISSING, "the first");
    let other = autofs.visitor(|| stat("at/file", 0));
    other.expect_waiting("the second");
    must(
        call(Sys::kill, [doomed.0 as u64, sys::SIGKILL as u64]),
        "kill",
    );
    let ended = sys::term_signal(sys::wait(doomed.0));
    expect(ended, Some(sys::SIGKILL), "the killed one");
    autofs.expect_none("after the first is gone");
    autofs.fill();
    autofs.ready(&request);
    expect(other.finish("the second"), Ok(()), "the second");
    autofs.empty();
}

/// Requests wait for room in the pipe.
fn a_full_pipe(autofs: &Autofs) {
    // Another end of the pipe, by its name in /proc.
    let name = text(&format!("/proc/self/fd/{}", autofs.pipe));
    let flags = O_WRONLY | O_NONBLOCK;
    let writer = must(call(Sys::openat, [CWD, at(&name), flags]), "the pipe");
    let page = [0u8; 4096];
    let write = [writer, page.as_ptr() as u64, page.len() as u64];
    let mut pages = 0;
    while call(Sys::write, write).is_ok() {
        pages += 1;
    }
    let doomed = autofs.visitor(|| stat("at/file", 0));
    let visitor = autofs.visitor(|| stat("at/file", 0));
    doomed.expect_waiting("a full pipe");
    visitor.expect_waiting("a full pipe");
    // Linux gives the others the end of the one that writes, as error 512.
    if is_epitaph() {
        let kill = [doomed.0 as u64, sys::SIGKILL as u64];
        must(call(Sys::kill, kill), "kill");
        sys::wait(doomed.0);
    }
    let mut buffer = [0u8; 4096];
    let read = [autofs.pipe as u64, buffer.as_mut_ptr() as u64, 4096];
    for _ in 0..pages {
        expect(call(Sys::read, read), Ok(4096), "what filled the pipe");
    }
    close(writer as i32);
    expect(autofs.serve(visitor), (1, Ok(())), "once there is room");
    if !is_epitaph() {
        expect(doomed.finish("the other"), Ok(()), "the other");
    }
    autofs.empty();
}

/// Idle mounts go, and come back for the next visitor.
fn expiry(autofs: &Autofs) {
    let refused = |how, why: &str| {
        let expiry = autofs.expire(how);
        expect(expiry.finish(why), Err(EAGAIN), why);
        autofs.expect_none(why);
    };
    autofs.fill();
    refused(0, "without a timeout");
    must(autofs.control(Control::Timeout, 1), "TIMEOUT");
    let file = must(open("at/file", 0), "a file") as i32;
    std::thread::sleep(Duration::from_millis(1100));
    refused(IMMEDIATE, "an open file");
    refused(0, "an open file");
    close(file);

    // Whoever comes while the mount goes waits for that, and asks.
    let expiry = autofs.expire(IMMEDIATE);
    let request = autofs.expect(EXPIRE, "an idle mount");
    let visitor = autofs.visitor(|| open("at/file", 0));
    let looks = autofs.visitor(|| stat("at", 0));
    visitor.expect_waiting("a mount that goes");
    looks.expect_waiting("a mount that goes");
    expiry.expect_waiting("a mount that goes");
    must(umount(&autofs.path, 0), "umount");
    autofs.ready(&request);
    expect(expiry.finish("expiry"), Ok(()), "expiry");
    // Somebody who only looks may still wait for the mount of another.
    expect(autofs.serve(visitor), (1, Ok(())), "a visitor after it");
    expect(looks.finish("a look"), Ok(()), "a look");
    autofs.empty();

    // The daemon may leave the mount.
    autofs.fill();
    let expiry = autofs.expire(IMMEDIATE);
    let request = autofs.expect(EXPIRE, "an idle mount");
    let visitor = autofs.visitor(|| open("at/file", 0));
    visitor.expect_waiting("a mount that may go");
    autofs.fail(&request, EBUSY);
    expect(expiry.finish("a refusal"), Err(EBUSY), "a refusal");
    expect(
        autofs.serve(visitor),
        (0, Ok(())),
        "a visitor after a refusal",
    );

    let used = control(Control::AskUnmount, autofs.root, 0, None);
    let used = used.map(|(_, _, argument)| halves(argument).0);
    expect(used, Ok(0), "ASKUMOUNT with a mount on it");
    autofs.empty();
    must(autofs.control(Control::Timeout, 0), "TIMEOUT");
}

/// After a second without a visitor.
fn idle_time(autofs: &Autofs) {
    must(autofs.control(Control::Timeout, 1), "TIMEOUT");
    let visitor = autofs.visitor(|| stat("at/file", 0));
    expect(autofs.serve(visitor), (1, Ok(())), "a visitor");
    let young = autofs.expire(0).finish("a young mount");
    expect(young, Err(EAGAIN), "a young mount");
    std::thread::sleep(Duration::from_millis(1100));
    let expiry = autofs.expire(0);
    let request = autofs.expect(EXPIRE, "an old mount");
    must(umount(&autofs.path, 0), "umount");
    autofs.ready(&request);
    expect(expiry.finish("expiry"), Ok(()), "expiry");
    must(autofs.control(Control::Timeout, 0), "TIMEOUT");
}

/// Without a daemon the directory is a plain, empty one.
fn without_a_daemon(autofs: &mut Autofs) {
    let visitors = [(); 3].map(|()| autofs.visitor(|| open("at/file", 0)));
    autofs.expect(MISSING, "visitors");
    for visitor in &visitors {
        visitor.expect_waiting("before the daemon goes");
    }
    must(autofs.control(Control::Catatonic, 0), "CATATONIC");
    for visitor in visitors {
        expect(visitor.finish("no daemon"), Err(ENOENT), "no daemon");
    }
    let empty = || match (names("at"), stat("at/file", 0)) {
        (0, Err(ENOENT)) => Ok(0),
        _ => Err(EIO),
    };
    let visitor = autofs.visitor(empty);
    expect(visitor.finish("no daemon"), Ok(()), "an empty directory");
    let expiry = autofs.expire(IMMEDIATE);
    expiry.finish("expiry").expect_err("there is nothing");

    // Another daemon takes over.
    close(autofs.pipe);
    let (pipe, writer) = sys::pipe_pair();
    let set = |fd: i32| autofs.control(Control::SetPipe, pair(fd as u32, 0));
    expect(set(-1), Err(EINVAL), "SETPIPEFD of nothing");
    expect(set(999), Err(EBADF), "SETPIPEFD of no file");
    expect(set(autofs.root), Err(EPIPE), "SETPIPEFD of a directory");
    must(set(writer), "SETPIPEFD");
    close(writer);
    autofs.pipe = pipe;
    expect(
        autofs.visit(|| open("at/file", 0)),
        (true, Ok(())),
        "a new one",
    );
}

/// A daemon that ends leaves nobody waiting. Linux only finds out with the
/// next request.
fn a_dead_daemon() {
    for reads in [true, false] {
        let autofs = Autofs::new(&path("dead"));
        let waits = is_epitaph().then(|| {
            let visitor = autofs.visitor(|| open("dead/file", 0));
            match reads {
                true => drop(autofs.expect(MISSING, "a visitor")),
                false => visitor.expect_waiting("a request that nobody reads"),
            }
            visitor
        });
        close(autofs.pipe);
        if let Some(visitor) = waits {
            let got = visitor.finish("a dead daemon");
            expect(got, Err(ENOENT), "whoever waited for a dead daemon");
        }
        for _ in 0..2 {
            let visitor = autofs.visitor(|| open("dead/file", 0));
            let got = visitor.finish("a dead daemon");
            expect(got, Err(ENOENT), "a visitor of a dead daemon");
        }
        // The descriptor is closed.
        let (pipe, writer) = sys::pipe_pair();
        close(writer);
        let mut autofs = autofs;
        autofs.pipe = pipe;
    }
}

/// The end of the last mount closes the pipe.
fn the_end() {
    let autofs = Autofs::new(&path("dead"));
    expect(
        cases::supervise::ready(autofs.pipe, 0),
        0,
        "the pipe of a mount",
    );
    let root = autofs.root;
    must(umount(&autofs.path, MNT_DETACH), "umount");
    close(root);
    let hung_up = cases::supervise::poll(autofs.pipe, 0, PATIENCE);
    expect(hung_up, cases::supervise::POLLHUP, "the pipe after it");
    close(autofs.pipe);
    std::mem::forget(autofs);
}

/// Someone in another mount namespace goes there: the mount comes to them if
/// the namespaces share it.
fn another_namespace(autofs: &Autofs) {
    must(mount("", "/", "", MS_REC | MS_SHARED), "shared mounts");
    let there = |private: bool, then: fn() -> Result<u64, i32>| {
        autofs.visitor(move || {
            must(unshare(CLONE_NEWNS), "unshare");
            if private {
                must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
            }
            then()
        })
    };
    let shared = there(false, || open("at/file", 0));
    expect(autofs.serve(shared), (1, Ok(())), "a shared mount");
    autofs.empty();
    // It would never see what the daemon mounts.
    let private = there(true, || open("at/file", 0));
    let (requests, result) = autofs.serve(private);
    expect((requests, result), (0, Err(EPERM)), "a private mount");
    if is_epitaph() {
        // Linux looks only at the mounts of the daemon.
        let user = there(false, || {
            must(open("at/file", 0), "the file");
            std::thread::sleep(Duration::from_secs(30));
            Ok(0)
        });
        std::thread::sleep(Duration::from_millis(50));
        let expiry = autofs.expire(IMMEDIATE).finish("a use elsewhere");
        expect(expiry, Err(EAGAIN), "a use elsewhere");
        must(
            call(Sys::kill, [user.0 as u64, sys::SIGKILL as u64]),
            "kill",
        );
        sys::wait(user.0);
    }
    if autofs.is_filled() {
        autofs.empty();
    }
    must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
}

/// A daemon knows processes by the numbers of its own namespace, and those
/// that have none there get nothing.
fn another_pid_namespace() {
    let (ready, is_ready) = sys::pipe_pair();
    let (done, is_done) = sys::pipe_pair();
    let daemon = sys::spawn(|| {
        must(unshare(CLONE_NEWPID), "unshare");
        let first = sys::spawn(|| {
            must(call(Sys::setsid, [0; 0]), "setsid");
            expect(call(Sys::getpgid, [0]), Ok(1), "the daemon's group");
            let autofs = Autofs::new(&path("other"));
            let visitor = autofs.visitor(|| open("other/file", 0));
            let request = autofs.expect(MISSING, "a visitor");
            expect((request.pid, request.tgid), (2, 2), "the visitor's number");
            autofs.fill();
            autofs.ready(&request);
            expect(visitor.finish("a visitor"), Ok(()), "a visitor");
            autofs.empty();
            must(
                call(Sys::write, [is_ready as u64, at(&text("x")), 1]),
                "write",
            );
            let mut byte = [0u8];
            must(
                call(Sys::read, [done as u64, byte.as_mut_ptr() as u64, 1]),
                "read",
            );
            autofs.expect_none("someone without a number");
            0
        });
        sys::exit_code(sys::wait(first)).unwrap_or(1)
    });
    let mut byte = [0u8];
    must(
        call(Sys::read, [ready as u64, byte.as_mut_ptr() as u64, 1]),
        "read",
    );
    expect(open("other/file", 0), Err(ENOENT), "without a number");
    must(
        call(Sys::write, [is_done as u64, at(&text("x")), 1]),
        "write",
    );
    expect(sys::wait(daemon), 0, "the daemon in a namespace");
    for fd in [ready, is_ready, done, is_done] {
        close(fd);
    }
}

fn main() {
    if !std::path::Path::new("/dev/autofs").exists() {
        skip("the kernel has no autofs");
    }
    inside(0, || {
        // The first process of a machine and its children may be in none.
        must(call(Sys::setpgid, [0, 0]), "setpgid");
        let _ = fs::remove_dir_all(HERE);
        for name in ["at", "other", "dead"] {
            must(fs::create_dir_all(path(name)), name);
        }
        must(symlink("at", path("link")), "a link");
        let mut autofs = Autofs::new(&path("at"));
        which_calls_ask(&autofs);
        requests_of_rings(&autofs);
        what_it_tells(&autofs);
        mount_points(&autofs);
        who_may_call(&autofs);
        the_daemon_goes_past(&autofs);
        a_failure(&autofs);
        many_visitors(&autofs);
        killed_visitors(&autofs);
        a_full_pipe(&autofs);
        expiry(&autofs);
        idle_time(&autofs);
        another_namespace(&autofs);
        without_a_daemon(&mut autofs);
        a_dead_daemon();
        the_end();
        another_pid_namespace();
        drop(autofs);
        expect(mount_at(&path("at")), None, "what is left");
    });
}
