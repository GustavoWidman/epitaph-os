//! Locks on the files of an NFS server that restarts, forgets its client or is
//! silent. A restart changes nothing about them. One that the server did not
//! keep is not taken again, as others may have had it meanwhile: who relied on
//! it hears of that until they have let go of it, and nothing that was written
//! under it gets to the file any more. The server is Linux on a machine beside.

use std::fs::{self, File};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::faults::{caught, SIGBUS};
use cases::ipc::{catch, expect_success};
use cases::kernel_log::KernelLog;
use cases::locks::{
    flock, record, F_OFD_SETLK, F_RDLCK, F_SETLK, F_SETLKW, F_UNLCK, F_WRLCK, LOCK_EX, LOCK_NB,
    LOCK_UN,
};
use cases::namespaces::{must, umount};
use cases::nfs_beside::{error, serve, serves, try_mount, Beside, AT};
use cases::nfs_use::{look_at_survey, Mapped};
use cases::raw::{call, Sys, EINTR};
use cases::supervise::{alive, pause, until};
use cases::sys;
use cases::turns::is_epitaph;

const EIO: i32 = 5;
const EAGAIN: i32 = 11;
const PAGE: usize = 4096;
/// Why the next kernel cannot go on with these programs.
const LOST: &str = "the server of this NFS mount took a file or a lock away from a program";
/// All of a file.
const ALL: (i64, i64) = (0, 0);
/// How long the client may take to go on with a server that is back.
const SOON: Duration = Duration::from_secs(10);

pub fn main() {
    if serves() {
        return serve();
    }
    let mut beside = Beside::find();
    must(fs::create_dir_all(AT), AT);
    beside.order("for name in fcntl flock shared queued apart dies; do echo old. > $name; done");
    must(try_mount("/", "vers=4.2,actimeo=1", 0), "mount");
    restart(&mut beside);
    lost(&mut beside);
    queued(&mut beside);
    killed(&mut beside);
    grace(&mut beside);
    must(umount(AT, 0), "umount");
}

fn open(name: &str) -> File {
    let path = format!("{AT}/{name}");
    must(File::options().read(true).write(true).open(&path), &path)
}

/// Whether a program at the server can have all of the file.
fn is_free(beside: &mut Beside, name: &str) -> bool {
    beside.order(&format!("try ex 0 0 {name}")) == "0"
}

fn read(file: &File) -> i32 {
    error(file.read_exact_at(&mut [0; 4], 0))
}

/// The errors of a read, a write and an `fsync`.
fn uses(file: &File) -> [i32; 3] {
    let written = error(file.write_all_at(b"new.", 0));
    [read(file), written, error(file.sync_all())]
}

/// The server has the locks again before anybody else can have them.
fn restart(beside: &mut Beside) {
    let (ranges, whole) = (open("fcntl"), open("flock"));
    assert_eq!(record(&ranges, F_SETLK, F_WRLCK, (0, 2)), 0);
    assert_eq!(record(&ranges, F_SETLK, F_RDLCK, (4, 1)), 0);
    assert_eq!(flock(&whole, LOCK_EX | LOCK_NB), 0);
    for file in [&ranges, &whole] {
        must(file.write_all_at(b"NEW.", 0), "write");
    }
    beside.order("stop");
    beside.order("start");
    // It has something to write yet, as only a part of the other is locked.
    for file in [&whole, &ranges] {
        must(file.sync_all(), "fsync after a restart");
    }
    let tries = ["sh 0 1 fcntl", "ex 4 1 fcntl", "sh 0 0 flock"];
    for lock in tries {
        let answer = beside.order(&format!("try {lock}"));
        assert_eq!(answer, EAGAIN.to_string(), "{lock} after a restart");
    }
    for lock in ["ex 2 2 fcntl", "sh 4 1 fcntl"] {
        assert_eq!(beside.order(&format!("try {lock}")), "0", "{lock}");
    }
    for name in ["fcntl", "flock"] {
        assert_eq!(beside.order(&format!("head -c 4 {name}")), "NEW.");
    }
    assert_eq!(record(&ranges, F_SETLK, F_UNLCK, ALL), 0);
    assert_eq!(flock(&whole, LOCK_UN), 0);
    assert!(is_free(beside, "fcntl") && is_free(beside, "flock"));
}

/// The server forgets its client, and others have the locks before that one
/// hears of it.
fn lost(beside: &mut Beside) {
    let mut log = KernelLog::from_now();
    let (ranges, second) = (open("fcntl"), open("fcntl"));
    let (whole, apart, shared) = (open("flock"), open("apart"), open("shared"));
    assert_eq!(record(&ranges, F_SETLK, F_WRLCK, ALL), 0);
    assert_eq!(flock(&whole, LOCK_EX | LOCK_NB), 0);
    assert_eq!(record(&shared, F_OFD_SETLK, F_RDLCK, ALL), 0);
    let map = Mapped::new(&whole, PAGE);
    let watched = Mapped::new(&open("flock"), PAGE);
    // From here on nothing is closed, which would save it.
    for file in [&ranges, &whole, &shared, &apart] {
        must(file.write_all_at(b"mine", 0), "write");
    }
    map.put(0, b"mine");
    beside.order("expire");
    for name in ["fcntl", "flock"] {
        assert_eq!(beside.order(&format!("lock ex 0 0 {name}")), "0");
        beside.order(&write_there(name));
    }
    // Nothing is wrong with a file without a lock.
    must(apart.sync_all(), "fsync without a lock");
    assert_eq!(beside.order("head -c 4 apart"), "mine");

    for file in [&ranges, &whole, &shared] {
        until("a lock is known to be lost", || uses(file).contains(&EIO));
    }
    // A process has its locks of `fcntl` for all its openings.
    for file in [&ranges, &second, &whole] {
        let [read, written, saved] = uses(file);
        assert_eq!((read, written), (EIO, EIO));
        // Linux has nothing to save, as it did not take the write.
        assert!(saved == EIO || !is_epitaph(), "fsync gave {saved}");
    }
    for name in ["fcntl", "flock"] {
        assert_eq!(beside.order(&format!("head -c 4 {name}")), "them");
    }
    if is_epitaph() {
        // Linux grants it, and reads fail all the same. What is written through
        // a mapping gets to the server there.
        assert_eq!(record(&ranges, F_SETLK, F_WRLCK, (0, 1)), EIO);
        assert_eq!(flock(&whole, LOCK_EX | LOCK_NB), EIO);
        let mut bytes = [0; 4];
        let raised = |access: &dyn Fn()| caught(0, access).map(|caught| caught.signal);
        assert_eq!(raised(&|| map.get(0, &mut [0])), Some(SIGBUS));
        assert_eq!(raised(&|| map.put(0, b"x")), Some(SIGBUS));
        // One who had no lock goes on with what is there.
        watched.get(0, &mut bytes);
        assert_eq!(&bytes, b"them");
        is_logged(&mut log, must(ranges.metadata(), "fstat").ino());
    }
    look_at_survey(|lines| assert!(lines.contains(LOST), "{lines}"));

    // It is over once all is let go, and a new lock is like any other.
    beside.order("let go");
    assert_eq!(record(&ranges, F_SETLK, F_UNLCK, ALL), 0);
    assert_eq!(flock(&whole, LOCK_UN), 0);
    assert_eq!(record(&shared, F_OFD_SETLK, F_UNLCK, ALL), 0);
    if is_epitaph() {
        // What was dropped is not forgotten with that.
        assert_eq!(error(whole.sync_all()), EIO);
    }
    let _ = (ranges.sync_all(), whole.sync_all(), shared.sync_all());
    look_at_survey(|lines| assert!(!lines.contains("NFS"), "{lines}"));
    assert_eq!(record(&ranges, F_SETLK, F_WRLCK, (0, 1)), 0);
    assert_eq!(flock(&whole, LOCK_EX | LOCK_NB), 0);
    let mut bytes = [0; 4];
    map.get(0, &mut bytes);
    if is_epitaph() {
        assert_eq!(&bytes, b"them");
    }
    for (file, name) in [(&ranges, "fcntl"), (&whole, "flock"), (&shared, "shared")] {
        assert_eq!(uses(file), [0; 3], "{name}");
        assert_eq!(beside.order(&format!("head -c 4 {name}")), "new.");
    }
    map.put(0, b"last");
    map.sync();
    assert_eq!(beside.order("head -c 4 flock"), "last");
}

/// Has a program at the server write `them` to a file.
fn write_there(name: &str) -> String {
    format!("printf them | dd of={name} conv=notrunc status=none")
}

/// Waits for the line about the locks on the file with number `ino`.
fn is_logged(log: &mut KernelLog, ino: u64) {
    let wanted = format!("locks on the file with inode number {ino} are lost");
    let mut line = None;
    until("a line in the log", || {
        line = log.find(|line| line.contains(&wanted));
        line.is_some()
    });
    let line = line.unwrap_or_default();
    println!("{line}");
    assert!(line.contains("changes under them"), "{line}");
}

/// A write under a lock is on its way as the server restarts and forgets its
/// client. It must not get there after what another wrote with that lock.
fn queued(beside: &mut Beside) {
    let file = open("queued");
    assert_eq!(record(&file, F_OFD_SETLK, F_WRLCK, ALL), 0);
    // With its page in memory a write asks the server for nothing.
    assert_eq!(read(&file), 0);
    beside.order("stop");
    must(file.write_all_at(b"mine", 0), "write");
    thread::scope(|scope| {
        let saved = scope.spawn(|| error(file.sync_all()));
        // It is sent, and will be again.
        thread::sleep(Duration::from_millis(200));
        assert!(!saved.is_finished());
        beside.order(&write_there("queued"));
        beside.order("forget");
        beside.order("start");
        let saved = saved.join().expect("fsync");
        assert_eq!(beside.order("head -c 4 queued"), "them");
        assert_eq!(saved, EIO);
    });
    assert_eq!(read(&file), EIO);
    drop(file);
    let file = open("queued");
    let mut bytes = [0; 4];
    must(file.read_exact_at(&mut bytes, 0), "read");
    assert_eq!(&bytes, b"them");
}

/// Programs that have locks are killed while the server is silent. They end all
/// the same, and their locks do once the server is back.
fn killed(beside: &mut Beside) {
    let children = ["fcntl", "dies"].map(|name| {
        let is_changed = name == "dies";
        let child = sys::spawn(|| {
            let file = open(name);
            // The look for it at the server is in the way for a moment.
            assert_eq!(record(&file, F_SETLKW, F_WRLCK, ALL), 0);
            if is_changed {
                must(file.write_all_at(b"last", 0), "write");
            }
            pause()
        });
        until("a child with a lock", || !is_free(beside, name));
        child
    });
    beside.order("silent 2");
    thread::sleep(Duration::from_millis(500));
    for child in children {
        let start = Instant::now();
        must(call(Sys::kill, [child as u64, 9]), "kill");
        assert_eq!(sys::term_signal(sys::wait(child)), Some(9));
        let took = start.elapsed();
        println!("it ended after {took:?}");
        // Linux waits for the server.
        let most = if is_epitaph() { 1 } else { 10 };
        assert!(took.as_secs() < most, "it ended after {took:?}");
    }
    let start = Instant::now();
    while !["fcntl", "dies"].iter().all(|name| is_free(beside, name)) {
        if start.elapsed() > SOON {
            fail("the locks of processes that are gone");
        }
        thread::sleep(Duration::from_millis(20));
    }
    println!("their locks ended after {:?}", start.elapsed());
}

/// While the server waits for the clients of before its restart, nobody gets a
/// new lock, and it does not say whether one is free. So everybody waits, and
/// hears signals.
fn grace(beside: &mut Beside) {
    // Nobody can open one either then.
    let file = open("apart");
    beside.order("await another");
    beside.order("stop");
    beside.order("start");
    must(file.sync_all(), "fsync");
    // With Linux only a signal that ends the process ends the wait.
    let signal = if is_epitaph() { sys::SIGUSR1 } else { 9 };
    for command in [F_SETLKW, F_SETLK] {
        let child = sys::spawn(|| {
            catch(sys::SIGUSR1, 0);
            assert_eq!(record(&file, command, F_WRLCK, ALL), EINTR);
            0
        });
        // It is not over at once.
        thread::sleep(Duration::from_millis(300));
        assert!(alive(child), "{command}");
        must(call(Sys::kill, [child as u64, signal as u64]), "kill");
        match is_epitaph() {
            true => expect_success(child, "one with a signal"),
            false => assert_eq!(sys::term_signal(sys::wait(child)), Some(9)),
        }
    }
}
