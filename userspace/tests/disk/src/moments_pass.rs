//! Has `epitaph-next-kernel start` have one kernel after another start while
//! programs have something open for a moment that no kernel takes over: a
//! filesystem that `fsopen` has begun, as whoever starts a container mounts some.
//! No unit may stop for it, whether the look before the start finds it or only the
//! kernel does, with all programs at rest. A unit that always has another one is
//! named, and nothing starts. One that keeps its own stops and is back.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::thread::{park, sleep};
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::mount_fds::fsopen;
use cases::raw::{call, Sys};
use cases::sys;
use disk::manager::{self, is_over, look, run, seen, systemctl, until, NEXT, SURVEY};
use disk::next::{say, Next};
use disk::objects::O_NONBLOCK;

/// Has `holds.service` begin a filesystem.
const OPEN: &str = "/run/open";
/// What the file that leads to it is called.
const FILE: &str = "anon_inode:[fscontext]";
/// There while it has one.
const OPENED: &str = "/run/opened";
/// Has it close that.
const CLOSE: &str = "/run/close";
/// There until the next look of a change has seen that nothing is open. The
/// filesystem is there after that look and before the start.
const OPEN_LATE: &str = "/run/open-late";
/// Stands before `systemctl`. A change asks for all units right after each look
/// at what is in the way, so what is open then was seen once.
const SYSTEMCTL: &str = "#!/bin/sh
if [ \"$1 $2 $4\" = 'show --property *' ]; then
    if rm /run/open-late 2>/dev/null; then
        touch /run/open
        until [ -e /run/opened ]; do sleep 0.01; done
    elif [ -e /run/opened ]; then
        touch /run/close
        while [ -e /run/opened ]; do sleep 0.01; done
    fi
fi
exec /real/systemctl \"$@\"
";
/// The units of this test, with what each has beside its name.
const OWN: [(&str, &str); 3] = [
    (
        "holds.service",
        "[Service]\nExecStart=/libexec/moments_pass hold\n",
    ),
    (
        "loops.service",
        "[Service]\nType=notify\nExecStart=/libexec/moments_pass loop\n",
    ),
    (
        "keeps.service",
        "[Service]\nType=notify\nExecStart=/libexec/moments_pass keep\n",
    ),
];
/// How many filesystems the last one has.
const KEPT: u32 = 3;
/// For how long a change waits for those to be over that come and go.
const PATIENCE: Duration = Duration::from_secs(10);
const SIGKILL: u64 = 9;

fn main() -> ! {
    match std::env::args().nth(1).as_deref() {
        None => manager::become_it(
            "/libexec/moments_pass",
            &OWN,
            Duration::from_secs(2),
            SYSTEMCTL,
        ),
        Some("hold") => hold(),
        Some("loop") => again_and_again(),
        Some("keep") => {
            let _begun: Vec<_> = (0..KEPT).map(|_| filesystem()).collect();
            manager::tell(b"READY=1");
            stay()
        }
        Some("test") => test(),
        Some(word) => fail(format!("no such word: {word}")),
    }
}

fn stay() -> ! {
    loop {
        park();
    }
}

/// One that is not mounted yet, and that only this leads to.
fn filesystem() -> OwnedFd {
    let context = must(fsopen("tmpfs"), "fsopen") as i32;
    // SAFETY: it is new, and nobody else has it.
    unsafe { OwnedFd::from_raw_fd(context) }
}

fn exists(path: &str) -> bool {
    Path::new(path).exists()
}

fn write(path: &str) {
    must(fs::write(path, ""), path);
}

/// Has a filesystem from when somebody asks until somebody has seen it.
fn hold() -> ! {
    let wait_for = |path| {
        while !exists(path) {
            sleep(Duration::from_millis(5));
        }
        must(fs::remove_file(path), path);
    };
    loop {
        wait_for(OPEN);
        let begun = filesystem();
        write(OPENED);
        wait_for(CLOSE);
        drop(begun);
        must(fs::remove_file(OPENED), OPENED);
    }
}

/// Has one process after another begin a filesystem, and the last one there until the
/// next has its own.
fn again_and_again() -> ! {
    let mut last = None;
    loop {
        let mut ends = [0; 2];
        must(call(Sys::pipe2, [ends.as_mut_ptr() as u64, 0]), "pipe2");
        // SAFETY: they are new, and nobody else has them.
        let [mut is_open, mut opened] = ends.map(|end| unsafe { File::from_raw_fd(end) });
        // SAFETY: the program has one thread.
        let child = match unsafe { sys::fork() } {
            0 => {
                let _begun = filesystem();
                must(opened.write_all(&[1]), "a pipe");
                stay()
            }
            child => child,
        };
        must(is_open.read_exact(&mut [0]), "a pipe");
        match last.replace(child) {
            None => manager::tell(b"READY=1"),
            Some(old) => {
                must(call(Sys::kill, [old as u64, SIGKILL]), "kill");
                must(call(Sys::wait4, [old as u64, 0, 0, 0]), "wait4");
            }
        }
        sleep(Duration::from_millis(20));
    }
}

fn test() -> ! {
    manager::to_console();
    let next = Next::on_disk();
    let mut number = 0;
    let mut install = || {
        number += 1;
        next.install(number);
    };
    install();
    systemctl(&["start", "holds.service"]);

    never_ends();
    let before = seen("holds.service");
    let opens = || {
        write(OPEN);
        until("a filesystem has begun", || exists(OPENED));
        let survey = must(fs::read_to_string(SURVEY), SURVEY);
        expect(
            survey.lines().count(),
            1,
            &format!("what is in the way: {survey}"),
        );
    };
    opens();
    let (looked, why, can_start) = look();
    let goes_on = looked.contains("Goes on: holds.service\n");
    expect(
        (goes_on, can_start),
        (true, true),
        &format!("{looked}{why}"),
    );

    opens();
    let told = starts();
    is_untouched(&told, &before);
    say("nothing stopped for what a look found once");

    install();
    let mut log = File::options();
    let log = log.read(true).custom_flags(O_NONBLOCK);
    let mut log = must(log.open("/dev/kmsg"), "/dev/kmsg");
    must(log.seek(SeekFrom::End(0)), "the end of the log");
    write(OPEN_LATE);
    let told = starts();
    is_untouched(&told, &before);
    let said = messages(&mut log);
    let is_late = said
        .lines()
        .any(|line| line.contains("Epitaph cannot leave its programs: ") && line.contains(FILE));
    expect(
        is_late,
        true,
        &format!("whether the kernel found it: {said}"),
    );
    say("nothing stopped for what came right before a start");

    install();
    systemctl(&["start", "keeps.service"]);
    let kept = seen("keeps.service");
    let told = starts();
    is_untouched(&told, &before);
    let more = format!(", and {} more like it", KEPT - 1);
    for line in [
        "Stopping keeps.service:",
        &more,
        "keeps.service was away for ",
    ] {
        expect(told.contains(line), true, &format!("{line:?} in {told}"));
    }
    let is_new = seen("keeps.service") != kept && manager::is_active("keeps.service");
    expect(
        is_new,
        true,
        "whether the one that keeps some started again",
    );
    say("nothing stopped for what ended by itself");
    stay()
}

/// What is left to read of the kernel's log, a message each time.
fn messages(log: &mut File) -> String {
    let mut said = String::new();
    let mut message = [0; 8192];
    while let Ok(length @ 1..) = log.read(&mut message) {
        said += &String::from_utf8_lossy(&message[..length]);
    }
    said
}

fn is_untouched(told: &str, before: &str) {
    expect(
        seen("holds.service"),
        before.to_owned(),
        &format!("the unit after {told}"),
    );
    expect(
        told.contains("holds.service"),
        false,
        &format!("whether it is named: {told}"),
    );
}

/// Has the next kernel start, and gives what that says.
fn starts() -> String {
    let old = must(fs::read("/sys/kernel/notes"), "the notes of the kernel");
    let done = run(NEXT, &["start"]);
    let told = String::from_utf8_lossy(&done.stdout).into_owned();
    expect(done.status.code(), Some(0), &told);
    let new = must(fs::read("/sys/kernel/notes"), "the notes of the kernel");
    expect(new != old, true, "whether another kernel runs");
    told
}

/// The unit has something open at each look, but always another one. Only somebody who
/// knows it can say whether it may stop.
fn never_ends() {
    systemctl(&["start", "loops.service"]);
    let before = seen("loops.service");
    let from = Instant::now();
    let done = run(NEXT, &["start"]);
    let took = from.elapsed();
    let told = String::from_utf8_lossy(&done.stdout).into_owned();
    let names = told.contains("\n  loops.service, ") && told.contains(FILE);
    let result = (done.status.code(), names, told.contains("Stopping"));
    expect(result, (Some(1), true, false), &told);
    let has_waited = took >= PATIENCE && took < 3 * PATIENCE;
    expect(
        has_waited,
        true,
        &format!("whether {took:?} is how long it waits"),
    );
    is_over();
    expect(seen("loops.service"), before, "the unit after that");
    systemctl(&["stop", "loops.service"]);
    say("nothing stopped for what comes again and again");
}
