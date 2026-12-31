//! Has programs go on with files of an NFS server under one kernel after
//! another. The server is Linux on a machine beside. Programs have files open
//! and locked there, map them, run one, are half through a directory, keep one
//! that has no name any more, write to one all the while and lose changes that
//! the server does not take. One has all that of an overlay on a directory of
//! the server, and another runs from there. The first process asks the server's
//! machine what it has of that. The machine mounts more of the server under a
//! later kernel, and one kernel starts while there is no server, which is back
//! afterwards and has forgotten everything. With a write on its way to a server
//! that says nothing, none starts, nor with a read by `io_uring` that takes
//! long, whose program then goes on without an answer.

use std::collections::BTreeSet;
use std::env;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{chown, fchown, FileExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::locks::{flock, record, F_OFD_SETLK, F_SETLK, F_WRLCK, LOCK_EX, LOCK_NB};
use cases::namespaces::{unshare, CLONE_NEWNS, MS_PRIVATE, MS_REC};
use cases::nfs_beside::{
    numbers, serve, serves, try_mount_of, Beside, AT, BELOW, SERVER, SLOW_PORT,
};
use cases::nfs_use::{entries, look_at_survey, same, soon, Mapped};
use cases::raw::{call, Sys, EACCES, EAGAIN, EBUSY, ECANCELED, EIO};
use cases::uring::{brief, enter, setup, Op, Ring, Sqe};
use cases::{fail, sys};
use disk::next::{self, is_emulated, say, Next};
use disk::stay::{self, compare, make, mount, unmount, Child, NODEV, NOEXEC, NOSUID};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// The kernel under which another mount comes.
const JOINED: u32 = 2;
/// The kernel that gives up as many starts once it has written all down.
const REFUSING: u32 = 3;
const REFUSED: u32 = 5;
/// The kernel that starts while there is no server.
const ALONE: u32 = 5;
/// The kernel that gets no more memory to go on with than was counted, and
/// leaves as little to the next one, which has no room to load another.
const TIGHT: u32 = 5;
/// The one that does not start as long as the server owes an answer.
const WAITING: u32 = 6;
/// How many milliseconds the server takes to answer the other mount, and to
/// have on its disk what was written there, by the kernel that starts.
const SLOW: [(u32, &str); 2] = [(JOINED, "slow 50 50"), (REFUSING, "slow 1 300")];
/// Where the other mount is.
const AGAIN: &str = "/tmp/again";
/// A file that nobody reads but for requests of `io_uring`.
const ASKED: &str = "asked";
/// Has this program do nothing but wait.
const WAIT: &str = "wait";
/// What an overlay has below, and where it is, with its other layers.
const LAYER: &str = "layer";
const ABOVE: &str = "/tmp/above";
const MERGED: &str = "/tmp/merged";
/// How many lines the files have that the server's machine made.
const LINES: usize = 40_000;
const PAGE: usize = 4096;
/// How many names there are in a directory.
const NAMES: usize = 300;
/// A user who owns a file there.
const USER: u32 = 1000;
/// The files of the program that loses changes, and its place among all.
const REFUSED_FILES: &str = "heard unheard";
const LOSER: usize = 5;
/// How long the first request to a server may take under the next kernel. One
/// that is lost on its way goes out again after a second.
const FIRST: Duration = Duration::from_millis(900);

fn main() -> ! {
    if env::args().nth(1).as_deref() == Some(WAIT) {
        stay::answer(|| ());
    }
    let bare = NOSUID | NODEV | NOEXEC;
    mount("proc", "/proc", "proc", bare, "");
    mount("tmpfs", "/tmp", "tmpfs", NOSUID | NODEV, "");
    if serves() {
        mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
        serve();
        fail("the server is over");
    }
    let next = Next::on_disk();
    stay::begin();
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    let mut beside = Beside::find();
    make(AT);
    make(AGAIN);
    join(AT, 2049);
    prepare(&mut beside);
    let children = [
        Child::new("with locks", locks),
        Child::new("with a file without a name", hides),
        Child::new("that maps a file", maps),
        Child::new("that is half through a directory", lists),
        Child::new("of another user", is_another),
        Child::new("that loses changes", loses),
        runs("that runs from the server", format!("{AT}/program"), || ()),
        Child::new("with an overlay on the server", layers),
        runs(
            "that runs from an overlay",
            format!("{MERGED}/program"),
            || merge("runs"),
        ),
    ];
    // Its changes are lost right before the first start.
    beside.order(&format!("chown 0:0 {REFUSED_FILES}"));
    children[LOSER].look();
    let mut writers = vec![Child::new("that writes", || writes(AT))];
    let first = must(File::create(format!("{AT}/first")), "create");
    for number in 1..=KERNELS {
        match number {
            REFUSING => next.load_with(number, &format!("epitaph.handover=refuses:{REFUSED}")),
            TIGHT => next.load_with(number, "epitaph.handover=tight"),
            _ => next.load(number),
        }
        match number {
            JOINED => {
                beside.order(&format!("chown {USER}:{USER} {REFUSED_FILES}"));
                join(AGAIN, SLOW_PORT);
                writers.push(Child::new("that writes far away", || writes(AGAIN)));
                writers.push(Child::new("that writes much", fills));
            }
            ALONE => {
                writers.drain(..).for_each(Child::end);
                for at in [AT, AGAIN] {
                    has_written(&mut beside, at);
                }
                // Nobody waits for the end of an opening.
                soon("the end of what was written", || {
                    let opened = beside.order("opened");
                    !opened.contains("much") && !opened.contains("written")
                });
            }
            WAITING => {
                silent(&mut beside, &first);
                asks(&mut beside);
            }
            _ => {}
        }
        if let Some((_, slow)) = SLOW.iter().find(|(own, _)| *own == number) {
            beside.order(slow);
        }
        if number == REFUSING + 1 {
            (0..REFUSED).for_each(|_| start(Err(ECANCELED)));
            children.iter().for_each(Child::look);
        }
        let seen = look(&mut beside);
        if number == ALONE {
            // It would have to be there for a write.
            must(call(Sys::sync, []), "sync");
            beside.order("stop");
        }
        start(Ok(0));
        next::look_at_count(number);
        if number == ALONE {
            beside.order("start");
        }
        let begun = Instant::now();
        must(first.write_all_at(&[number as u8; 100], 0), "write");
        must(first.sync_all(), "fsync");
        let took = begun.elapsed();
        say(&format!("the server has a write {took:?} after the start"));
        if number != ALONE && !is_emulated() && took > FIRST {
            fail("the first request takes long");
        }
        children.iter().chain(&writers).for_each(Child::look);
        compare(&seen, &look(&mut beside));
        say(&format!("files of a server are kept under kernel {number}"));
    }
    drop(first);
    children.into_iter().for_each(Child::end);
    // The last to close a file that has no name takes it away.
    soon("the end of a file without a name", || {
        let names = entries(Path::new(AT));
        !names.iter().any(|name| name.starts_with(".nfs"))
    });
    // Nobody waits for the end of an opening.
    let mut opened = String::new();
    soon("the end of all that was open", || {
        let still = beside.order("opened");
        if still != opened {
            say(&format!("the server still has open: {still:?}"));
        }
        opened = still;
        opened.is_empty()
    });
    for at in [AT, AGAIN] {
        must(unmount(at, 0), at);
    }
    soon("the end of the clients", || beside.order("clients") == "0");
    say(&format!(
        "files of a server went on under {KERNELS} kernels"
    ));
    loop {
        thread::park();
    }
}

fn join(at: &str, port: u16) {
    let options = format!("vers=4.2,port={port}");
    must(try_mount_of((SERVER, "/"), at, &options, 0), at);
}

/// Has the server's machine make the files that the programs use, and puts this
/// program there.
fn prepare(beside: &mut Beside) {
    for name in ["locked", "mapped", ASKED] {
        beside.order(&format!("numbers {LINES} {name}"));
    }
    beside.order(&format!(
        "echo here > {BELOW}/below; mkdir many; cd many; \
         i=0; while [ $i -lt {NAMES} ]; do : > file_$i; i=$((i+1)); done"
    ));
    beside.order(&format!(
        "mkdir {LAYER} {LAYER}/many; cd {LAYER}/many; \
         i=0; while [ $i -lt {NAMES} ]; do : > file_$i; i=$((i+1)); done"
    ));
    for number in 0..=KERNELS {
        beside.order(&format!("numbers {LINES} {LAYER}/copied_{number}"));
    }
    beside.order(&format!("numbers {LINES} {LAYER}/gone"));
    let own = must(env::current_exe(), "this program");
    for at in [format!("{AT}/program"), format!("{AT}/{LAYER}/program")] {
        must(fs::copy(&own, &at), "a program there");
    }
}

/// What the kernel says of the mounts, and the server of what is open and
/// locked.
fn look(beside: &mut Beside) -> Vec<(String, String)> {
    let mounts = "/proc/self/mountinfo";
    let below = format!("{AT}/{BELOW}/below");
    let text = must(fs::read_to_string(&below), &below);
    // Nobody waits for the end of an opening.
    soon("the end of a file that was read", || {
        !beside.order("opened").contains("below ")
    });
    let mut seen = vec![
        (below, text),
        (mounts.into(), must(fs::read_to_string(mounts), mounts)),
        ("what is open".into(), beside.order("opened")),
    ];
    for range in ["0 10", "10 10", "20 10", "30 10"] {
        let answer = beside.order(&format!("try ex {range} locked"));
        seen.push((format!("a lock of {range}"), answer));
    }
    seen.push((
        "a lock of all".into(),
        beside.order("try ex 0 0 locked_whole"),
    ));
    seen
}

/// Starts the next kernel, or has it given up.
fn start(wanted: Result<u64, i32>) {
    let mut busy = 0;
    loop {
        match next::reboot() {
            Err(EBUSY) if busy < 20 => {
                busy += 1;
                thread::sleep(Duration::from_millis(20));
            }
            result => {
                expect(result, wanted, "starting the next kernel");
                break;
            }
        }
    }
    if busy != 0 {
        say(&format!("{busy} starts were refused before one"));
    }
}

/// Has the server say nothing while a write is on its way to it, which keeps
/// the next kernel from starting.
fn silent(beside: &mut Beside, file: &File) {
    beside.order("silent 5");
    thread::sleep(Duration::from_millis(600));
    thread::scope(|scope| {
        scope.spawn(|| {
            must(file.write_all_at(b"on its way", 200), "write");
            must(file.sync_all(), "fsync");
        });
        thread::sleep(Duration::from_millis(100));
        let begun = Instant::now();
        expect(next::reboot(), Err(EIO), "a start with a write on its way");
        say(&format!("that was refused after {:?}", begun.elapsed()));
    });
}

/// Has requests of rings read a file there, which takes the server seconds.
/// They are over by themselves, so nothing is said to be in the way, but a
/// start is given up. Then the thread that asked goes on, and the one that
/// waits for a result waits on. Each has its result once the server answers.
///
/// A server that owes something and says nothing at all would keep programs
/// from resting. So it answers a read that began before those of the rings.
fn asks(beside: &mut Beside) {
    let path = format!("{AGAIN}/{ASKED}");
    let file = must(File::open(&path), &path);
    let text = numbers(LINES);
    let ask = |ring: &Ring, piece: usize, buffer: &mut [u8]| {
        let read = Sqe::new(Op::READ, piece as u64).on(&file).into(buffer);
        ring.start(&[read.off((piece * PAGE) as u64)]);
    };
    let has = |ring: &Ring, piece: usize, buffer: &[u8]| {
        let result = brief(&ring.wait());
        expect(result, (piece as u64, PAGE as i32), "a read by a ring");
        same("what a ring read", buffer, &text[piece * PAGE..][..PAGE]);
        expect(ring.peek(), None, "another result");
    };
    let (turns, is_over) = (AtomicU64::new(0), AtomicBool::new(false));
    let (has_waited, have_asked) = (AtomicBool::new(false), Barrier::new(3));
    let long = Duration::from_secs(4);
    beside.order(&format!("slow {0} {0}", long.as_millis()));
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut buffer = [0; PAGE];
            must(file.read_exact_at(&mut buffer, 50 * PAGE as u64), "read");
            same("a read before", &buffer, &text[50 * PAGE..][..PAGE]);
        });
        // The rest is what the start may take to get to the server.
        thread::sleep(long * 3 / 4);
        scope.spawn(|| {
            let deferring = setup::SINGLE_ISSUER | setup::DEFER_TASKRUN;
            let rings = [Ring::new(2), Ring::with(2, deferring)];
            let mut buffers = [[0; PAGE]; 2];
            for (piece, ring) in rings.iter().enumerate() {
                ask(ring, piece, &mut buffers[piece]);
            }
            have_asked.wait();
            while !is_over.load(Ordering::Acquire) {
                let ready = [&rings[0], &rings[1]].map(Ring::ready);
                expect(ready, [0; 2], "results without an answer");
                turns.fetch_add(1, Ordering::Release);
                thread::sleep(Duration::from_millis(1));
            }
            for (piece, ring) in rings.iter().enumerate() {
                has(ring, piece, &buffers[piece]);
            }
        });
        scope.spawn(|| {
            let (ring, mut buffer) = (Ring::new(2), [0; PAGE]);
            ask(&ring, 2, &mut buffer);
            have_asked.wait();
            must(ring.enter(0, 1, enter::GETEVENTS), "io_uring_enter");
            has_waited.store(true, Ordering::Release);
            has(&ring, 2, &buffer);
        });
        have_asked.wait();
        thread::sleep(Duration::from_millis(100));
        look_at_survey(|lines| expect(lines, "", "what is in the way"));
        let begun = Instant::now();
        expect(
            next::reboot(),
            Err(EBUSY),
            "a start with reads on their way",
        );
        let (took, before) = (begun.elapsed(), turns.load(Ordering::Acquire));
        soon("a program that goes on", || {
            turns.load(Ordering::Acquire) > before + 10
        });
        let waits = !has_waited.load(Ordering::Acquire);
        expect(waits, true, "whether the other one waits on");
        // Whoever has these answers asks for the attributes again and for more
        // of the file ahead. If that took as long as the reads, the file would
        // be open until then.
        beside.order("slow 1 1");
        is_over.store(true, Ordering::Release);
        say(&format!(
            "that was refused after {took:?}, with three reads"
        ));
    });
    drop(file);
    // Nobody waits for the end of an opening.
    soon("the end of a file that rings read", || {
        !beside.order("opened").contains(ASKED)
    });
}

/// Has a file open with locks of each kind, and changes it.
fn locks() -> impl FnMut() {
    let open = |name: &str| {
        let path = format!("{AT}/{name}");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        must(options.open(&path), &path)
    };
    let file = open("locked");
    expect(
        record(&file, F_OFD_SETLK, F_WRLCK, (0, 10)),
        0,
        "F_OFD_SETLK",
    );
    expect(record(&file, F_SETLK, F_WRLCK, (20, 10)), 0, "F_SETLK");
    let whole = open("locked_whole");
    expect(flock(&whole, LOCK_EX), 0, "flock");
    let mut text = numbers(LINES);
    let mut turn = 0;
    move || {
        turn += 1;
        let mut is = vec![0; text.len()];
        must(file.read_exact_at(&mut is, 0), "read");
        same("the file with locks", &is, &text);
        let piece = format!("turn {turn} ");
        let at = turn * PAGE - 3;
        text[at..at + piece.len()].copy_from_slice(piece.as_bytes());
        must(file.write_all_at(piece.as_bytes(), at as u64), "write");
        must(file.sync_all(), "fsync");
        let same_file = must(whole.metadata(), "fstat").ino();
        let others = [open("locked"), open("locked_whole")];
        expect(
            must(others[1].metadata(), "fstat").ino(),
            same_file,
            "its number",
        );
        let taken = record(&others[0], F_OFD_SETLK, F_WRLCK, (0, 10));
        expect(taken, EAGAIN, "a lock that is taken");
        expect(flock(&others[1], LOCK_EX | LOCK_NB), EAGAIN, "flock");
    }
}

/// Has a file open that has no name any more.
fn hides() -> impl FnMut() {
    let path = format!("{AT}/gone");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    let file = must(options.open(&path), &path);
    must(fs::remove_file(&path), &path);
    let mut text = Vec::new();
    move || {
        let mut is = vec![0; text.len()];
        must(file.read_exact_at(&mut is, 0), "read");
        same("a file without a name", &is, &text);
        expect(Path::new(&path).exists(), false, "whether it has its name");
        must(file.write_all_at(&[b'x'; 5000], text.len() as u64), "write");
        text.extend([b'x'; 5000]);
    }
}

/// Changes a file by a mapping, which has no descriptor.
fn maps() -> impl FnMut() {
    let mut text = numbers(LINES);
    let path = format!("{AT}/mapped");
    let file = OpenOptions::new().read(true).write(true).open(&path);
    let mapped = Mapped::new(&must(file, &path), text.len());
    let mut turn = 0;
    move || {
        turn += 1;
        let mut is = vec![0; text.len()];
        mapped.get(0, &mut is);
        same("a mapped file", &is, &text);
        for at in [turn * PAGE + 5, text.len() - 100 * turn] {
            text[at] = b'A' + turn as u8;
            mapped.put(at, &text[at..=at]);
        }
        // Half of the time the kernel has to see to that as it leaves.
        if turn % 2 == 0 {
            mapped.sync();
        }
    }
}

/// Is in a directory and reads some names of it under each kernel.
fn lists() -> impl FnMut() {
    let path = format!("{AT}/many");
    must(env::set_current_dir(&path), &path);
    let directory = must(File::open("."), "the directory");
    let mut names = BTreeSet::new();
    let mut turns = 0;
    move || {
        turns += 1;
        // All others at the end.
        let mut left = if turns > KERNELS { usize::MAX } else { 1 };
        while left != 0 {
            let more = stay::entries(&directory, 1024);
            left = if more.is_empty() { 0 } else { left - 1 };
            for name in more {
                expect(names.insert(name.clone()), true, &name);
            }
        }
        expect(Path::new("file_7").exists(), true, "a name in it");
        if turns > KERNELS {
            expect(names.len(), NAMES + 2, "how many names there were");
        }
    }
}

/// Has files asked for in the name of the user alone. The first process hears
/// of this one as before.
fn asks_as_user() {
    must(call(Sys::setgroups, [0, 0]), "setgroups");
    for own in [Sys::setfsgid, Sys::setfsuid] {
        must(call(own, [USER.into()]), "the user");
        // It never fails, and returns who it was.
        let is = must(call(own, [USER.into()]), "the user");
        expect(is, USER.into(), "who asks for files");
    }
}

/// Writes to a file that only another user may use, whom the server is asked
/// for.
fn is_another() -> impl FnMut() {
    let path = format!("{AT}/private");
    must(fs::write(&path, "0"), &path);
    let mode = PermissionsExt::from_mode(0o600);
    must(fs::set_permissions(&path, mode), &path);
    must(chown(&path, Some(USER), Some(USER)), &path);
    asks_as_user();
    let file = OpenOptions::new().read(true).write(true).open(&path);
    let file = must(file, &path);
    let mut turn = 0u8;
    move || {
        let mut is = [0];
        must(file.read_exact_at(&mut is, 0), "read");
        expect(is[0], b'0' + turn, "what another user wrote");
        turn += 1;
        must(file.write_all_at(&[b'0' + turn], 0), "write");
        must(file.sync_all(), "fsync");
    }
}

/// Writes to files that the server no longer lets it change, and hears of that
/// once by each descriptor, also by those that it asks under the next kernel.
fn loses() -> impl FnMut() {
    let open = |name: &str| {
        let path = format!("{AT}/{name}");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        must(options.open(&path), &path)
    };
    for name in REFUSED_FILES.split(' ') {
        let file = open(name);
        must(file.set_permissions(PermissionsExt::from_mode(0o600)), name);
        must(fchown(&file, Some(USER), Some(USER)), name);
    }
    asks_as_user();
    let [first, second, third] = [(); 3].map(|()| open("heard"));
    let alone = open("unheard");
    fn failed(result: io::Result<()>) -> Option<i32> {
        result.err().and_then(|why| why.raw_os_error())
    }
    let sync = |file: &File| failed(file.sync_all());
    let write = |file: &File| failed(file.write_all_at(b"changes", 0));
    let mut turn = 0;
    move || {
        turn += 1;
        match turn {
            2 => {
                expect(write(&first), None, "a write");
                expect(sync(&first), Some(EIO), "the first fsync");
                expect(sync(&first), None, "another fsync");
                // The kernel has it go to the server as it leaves.
                expect(write(&alone), None, "a write that nobody asks for");
            }
            3 => {
                expect(sync(&first), None, "an fsync after a start");
                expect(sync(&second), Some(EIO), "that of another one");
                expect(sync(&second), None, "its second fsync");
                expect(write(&third), Some(EIO), "the next write of a third");
                expect(sync(&alone), Some(EIO), "the fsync that comes late");
                // It has to read again what was lost. Root could.
                expect(write(&alone), Some(EACCES), "a write of the same user");
            }
            4 => {
                for file in [&first, &second, &alone] {
                    expect(write(file), None, "a write that may be");
                    expect(sync(file), None, "an fsync of it");
                }
            }
            _ => {}
        }
    }
}

/// Has an overlay on what the server has, which only this process sees. Changes
/// go to a directory `name` in memory.
fn merge(name: &str) {
    must(unshare(CLONE_NEWNS), "unshare");
    mount("none", "/", "", MS_REC | MS_PRIVATE, "");
    let above = format!("{ABOVE}/{name}");
    for path in [&format!("{above}/upper"), &format!("{above}/work"), MERGED] {
        make(path);
    }
    let options = format!("lowerdir={AT}/{LAYER},upperdir={above}/upper,workdir={above}/work");
    mount("overlay", MERGED, "overlay", 0, &options);
}

/// Has files of an overlay open and mapped whose data the server has. Under each
/// kernel one of them is copied, which its descriptor from before then reads,
/// but does not map, and names are asked for that nobody had. One lost its name
/// in the overlay, a directory is half read, and a lock stays.
fn layers() -> impl FnMut() {
    fn path(name: &str) -> String {
        format!("{MERGED}/{name}")
    }
    fn open(name: &str) -> File {
        must(File::open(path(name)), name)
    }
    fn copied(number: u32) -> String {
        format!("copied_{number}")
    }
    merge("layers");
    let text = numbers(LINES);
    let begin = |number| {
        let file = open(&copied(number));
        let mapped = Mapped::to_read(&file, text.len());
        (file, mapped)
    };
    let files: Vec<_> = (0..=KERNELS).map(begin).collect();
    let gone = open("gone");
    must(fs::remove_file(path("gone")), "a file of the overlay");
    let last = &files[KERNELS as usize].0;
    expect(flock(last, LOCK_EX | LOCK_NB), 0, "flock");
    let directory = open("many");
    let mut names = BTreeSet::new();
    let mut turn = 0;
    move || {
        let page = |at: usize| &text[at * PAGE..][..PAGE];
        // Another one under each kernel.
        let place = 3 + 5 * turn as usize;
        let mut is = [0; PAGE];
        must(gone.read_exact_at(&mut is, (place * PAGE) as u64), "read");
        same("a file without a name", &is, page(place));
        expect(Path::new(&path("gone")).exists(), false, "its name");

        // It looks more often than there are kernels.
        let own = path(&copied(turn.min(KERNELS)));
        let writer = OpenOptions::new().write(true).open(&own);
        must(must(writer, &own).write_all_at(b"copied", 0), &own);
        for (number, (file, mapped)) in (0..).zip(&files) {
            let mut is = [0; 6];
            must(file.read_exact_at(&mut is, 0), "read");
            let wanted = if number <= turn {
                b"copied"
            } else {
                &text[..6]
            };
            same("the start of a file", &is, wanted);
            mapped.get(0, &mut is);
            same("what it maps", &is, &text[..6]);
            let mut is = [0; PAGE];
            must(file.read_exact_at(&mut is, (place * PAGE) as u64), "read");
            same("the rest of a file", &is, page(place));
            mapped.get((place + 1) * PAGE, &mut is);
            same("the rest of what it maps", &is, page(place + 1));
        }
        let name = format!("many/file_{turn}");
        expect(Path::new(&path(&name)).exists(), true, "a name");
        let another = open(&copied(KERNELS));
        expect(flock(&another, LOCK_EX | LOCK_NB), EAGAIN, "flock");

        turn += 1;
        let mut left = if turn > KERNELS { usize::MAX } else { 1 };
        while left != 0 {
            let more = stay::entries(&directory, 1024);
            left = if more.is_empty() { 0 } else { left - 1 };
            for name in more {
                expect(names.insert(name.clone()), true, &name);
            }
        }
        if turn > KERNELS {
            expect(names.len(), NAMES + 2, "how many names there were");
        }
    }
}

/// Runs the program at `path`, after `begin`.
fn runs(name: &'static str, path: String, begin: impl FnOnce()) -> Child {
    let path = must(CString::new(path), "a path");
    let wait = must(CString::new(WAIT), "an argument");
    let pid = sys::spawn(|| {
        begin();
        let args = [path.as_ptr() as u64, wait.as_ptr() as u64, 0];
        let none = [0u64];
        let call = call(
            Sys::execve,
            [
                path.as_ptr() as u64,
                args.as_ptr() as u64,
                none.as_ptr() as u64,
            ],
        );
        fail(format!("a program of the server: {call:?}"));
    });
    Child { name, pid }.ready()
}

/// The file that is written all the while by the mount `at`.
fn written(at: &str) -> String {
    format!("{at}/written_{}", &at[5..])
}

/// Never stops to write as much as the server takes, so that there is always
/// something that it has yet to have on its disk.
fn fills() -> impl FnMut() {
    const PIECE: usize = 256 << 10;
    let path = format!("{AGAIN}/much");
    let file = must(File::create(&path), &path);
    let written = Arc::new(AtomicU64::new(0));
    let count = written.clone();
    thread::spawn(move || {
        let piece = vec![7; PIECE];
        for number in 1..=u64::MAX {
            let at = number % 64 * PIECE as u64;
            must(file.write_all_at(&piece, at), "write");
            count.store(number, Ordering::Release);
        }
    });
    let mut last = 0;
    move || {
        soon("a further piece", || written.load(Ordering::Acquire) > last);
        last = written.load(Ordering::Acquire);
    }
}

/// Never stops to write lines to the end of a file.
fn writes(at: &str) -> impl FnMut() {
    let path = written(at);
    let written = Arc::new(AtomicU64::new(0));
    let count = written.clone();
    let mut file = must(File::options().append(true).create(true).open(&path), &path);
    thread::spawn(move || {
        for number in 1..=u64::MAX {
            must(file.write_all(format!("{number}\n").as_bytes()), "write");
            count.store(number, Ordering::Release);
            if number % 1000 == 0 {
                must(file.sync_all(), "fsync");
            }
            if number % 10 == 0 {
                thread::sleep(Duration::from_millis(1));
            }
        }
    });
    let mut last = 0;
    move || {
        soon("a further line", || written.load(Ordering::Acquire) > last);
        last = written.load(Ordering::Acquire);
    }
}

/// Looks whether the server has every line that was written.
fn has_written(beside: &mut Beside, at: &str) {
    let path = written(at);
    must(must(File::open(&path), &path).sync_all(), "fsync");
    let text = must(fs::read(&path), &path);
    let count = text.iter().filter(|&&byte| byte == b'\n').count();
    let name = path.rsplit('/').next().unwrap_or_default();
    beside.has_numbers(name, count);
    say(&format!("the server has all of {count} lines"));
}
