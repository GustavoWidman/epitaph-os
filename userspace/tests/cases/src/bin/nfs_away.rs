//! An NFS server that is gone: who waits for it hears of that when the options
//! or an administrator say so, and the mount goes away without the server. The
//! server is Linux on a machine beside.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::namespaces::{must, umount, MS_RDONLY};
use cases::nfs_beside::{error, mount, serve, serves, try_mount, try_mount_of, Beside, AT, SERVER};
use cases::raw::{call, Sys};
use cases::sys;
use cases::turns::is_epitaph;

/// What a program does with a file, and its name.
type Work<'a> = (&'a str, &'a dyn Fn(&File));

const ENOENT: i32 = 2;
const EIO: i32 = 5;
const MNT_FORCE: u64 = 1;
/// How long a client may take to notice that its server is back.
const BACK: Duration = Duration::from_secs(90);

fn main() {
    if serves() {
        return serve();
    }
    let mut beside = Beside::find();
    must(fs::create_dir_all(AT), AT);
    silent(&mut beside);
    refused(&mut beside);
    ended(&mut beside);
    forced(&mut beside);
}

/// The error for a name that nobody has asked for before.
fn look(name: &str) -> i32 {
    error(fs::metadata(format!("{AT}/{name}")))
}

/// Has three wait for the server at once, and returns how long the last of them
/// waited for an error.
fn wait() -> Duration {
    let start = Instant::now();
    thread::scope(|scope| {
        for part in 0..3 {
            scope.spawn(move || assert_eq!(look(&format!("none_{part}")), EIO));
        }
    });
    start.elapsed()
}

/// Waits until the mount goes on with the server, which it does by itself.
fn go_on() {
    let start = Instant::now();
    // A name that was asked for before may be remembered.
    let mut names = (0..).map(|turn| format!("back_{turn}"));
    while names.next().is_some_and(|name| look(&name) != ENOENT) {
        if start.elapsed() > BACK {
            fail("the server is there again, and the mount does not go on");
        }
        thread::sleep(Duration::from_millis(100));
    }
    println!("the mount goes on after {:?}", start.elapsed());
}

/// Nothing comes back, not even from its TCP.
fn silent(beside: &mut Beside) {
    // Two seconds, and as many again as nobody says that the server is away.
    mount("/", "vers=4.2,soft,timeo=10,retrans=1");
    assert_eq!(look("none"), ENOENT);
    // Linux waits for the end of the connection too, which it gives as long as
    // the server gives a client: `nfsd::LEASE`, 10 seconds.
    let (away, most) = if is_epitaph() { (7, 6) } else { (20, 19) };
    beside.order(&format!("silent {away}"));
    thread::sleep(Duration::from_millis(600));
    let took = wait();
    println!("no word from the server: failed after {took:?}");
    let (least, most) = (Duration::from_millis(1500), Duration::from_secs(most));
    assert!(took > least && took < most, "failed after {took:?}");
    go_on();
    must(umount(AT, 0), "umount");
}

/// Its machine says that there is no server.
fn refused(beside: &mut Beside) {
    // Two seconds.
    mount("/", "vers=4.2,soft,timeo=10,retrans=1");
    assert_eq!(look("none"), ENOENT);
    beside.order("stop");
    let took = wait();
    println!("no server: failed after {took:?}");
    let least = Duration::from_millis(1500);
    assert!(took > least && took < 20 * least, "failed after {took:?}");
    beside.order("start");
    go_on();
    must(umount(AT, 0), "umount");
}

/// A program that waits for the server without an end can be ended, by any
/// signal that does so elsewhere.
fn ended(beside: &mut Beside) {
    const SIGNALS: [i32; 2] = [15, 9];
    must(try_mount("/", "vers=4.2", 0), "mount");
    assert_eq!(look("none"), ENOENT);
    let files = SIGNALS.map(|signal| {
        let name = format!("{AT}/ended_{signal}");
        must(File::create(&name), &name)
    });
    beside.order("stop");
    let lookup = |_: &File| {
        look("not_asked_for");
    };
    let fsync = |file: &File| {
        must(file.write_all_at(b"changed", 0), "write");
        must(file.sync_all(), "fsync");
    };
    let works: [Work; 2] = [("a lookup", &lookup), ("an fsync", &fsync)];
    // Nothing ends a wait for pages on their way to the server on Linux.
    let works = &works[..if is_epitaph() { 2 } else { 1 }];
    for (signal, file) in SIGNALS.into_iter().zip(&files) {
        for &(what, work) in works {
            let child = sys::spawn(|| {
                work(file);
                0
            });
            thread::sleep(Duration::from_millis(300));
            must(call(Sys::kill, [child as u64, signal as u64]), "kill");
            let start = Instant::now();
            let status = sys::wait(child);
            let took = start.elapsed();
            assert_eq!(sys::term_signal(status), Some(signal), "{what}");
            println!("{what} is over {took:?} after signal {signal}");
            assert!(took < Duration::from_secs(5), "{what} took {took:?}");
        }
    }
    beside.order("start");
    go_on();
    for file in files {
        must(file.sync_all(), "fsync");
    }
    let there = beside.order("cat ended_*; rm ended_*");
    assert_eq!(there, "changed".repeat(if is_epitaph() { 2 } else { 0 }));
    must(umount(AT, 0), "umount");
}

/// Mounts go away without the server, one that is used if the waits in it are
/// ended. The last one ends the session too. Linux waits for the server to hear
/// of that as long as it takes, so there the server is back after a second.
fn forced(beside: &mut Beside) {
    const UNUSED: &str = "/tmp/nfs_unused";
    must(fs::create_dir_all(UNUSED), UNUSED);
    mount("/", "vers=4.2");
    let unused = try_mount_of((SERVER, "/"), UNUSED, "vers=4.2", MS_RDONLY);
    must(unused, "a second mount");
    assert_eq!(look("none"), ENOENT);
    beside.order("stop");
    let waits = thread::spawn(move || look("another"));
    thread::sleep(Duration::from_millis(500));
    assert!(!waits.is_finished(), "an answer without a server");
    must(umount(UNUSED, 0), "umount without a server");
    thread::scope(|scope| {
        if !is_epitaph() {
            scope.spawn(|| {
                thread::sleep(Duration::from_secs(1));
                beside.order("start");
            });
        }
        // Who waits is in the mount at first.
        let forced = umount(AT, MNT_FORCE);
        let end = waits.join().unwrap_or_else(|_| fail("who waited failed"));
        // Linux lets out a number there that is meant for itself.
        assert!(
            end == EIO || !is_epitaph() && end != 0,
            "{end} for who waited"
        );
        if forced.is_err() {
            must(umount(AT, MNT_FORCE), "umount -f");
        }
    });
}
