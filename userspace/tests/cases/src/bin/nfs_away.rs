//! An NFS server that is gone: who waits for it hears of that when the options
//! or an administrator say so, and the mount goes away without the server. The
//! server is Linux on a machine beside.

use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::namespaces::{must, umount, MS_RDONLY};
use cases::nfs_beside::{error, mount, serve, serves, try_mount_of, Beside, AT, SERVER};
use cases::turns::is_epitaph;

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
    // 24 seconds.
    mount("/", "vers=4.2,soft,timeo=60,retrans=3");
    assert_eq!(look("none"), ENOENT);
    beside.order("silent 40");
    thread::sleep(Duration::from_secs(1));
    let took = wait();
    println!("no word from the server: failed after {took:?}");
    let (least, most) = (Duration::from_secs(20), Duration::from_secs(32));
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
