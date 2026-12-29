//! An NFS server that answers late, forgets what it took, calls and does not
//! listen, or talks without end. What it says of a file later than it was asked
//! is not taken for news, it is given again what it lost, it gets no memory
//! without a limit, and it keeps nobody from going on. Something between the
//! client and Linux's server on the machine beside plays it.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::{Duration, Instant};

use cases::namespaces::{must, umount, MS_RDONLY};
use cases::nfs_beside::{numbers, serve, serves, try_mount_of, Beside, AT, SERVER};
use cases::nfs_between::{Between, Flood, Kind};

/// How long the server may go on after its client has left or had enough.
const MOST: Duration = Duration::from_secs(20);

fn main() {
    if serves() {
        return serve();
    }
    let mut beside = Beside::find();
    beside.order("echo old > late; echo old > file; mkdir -p d; touch d/a d/b d/c");
    must(fs::create_dir_all(AT), AT);
    let between = Between::start(&format!("{SERVER}:2049"));
    late(&mut beside, &between);
    forgets(&mut beside, &between);
    calls(&between);
    answers(&between);
}

fn mount(between: &Between) {
    mount_with(between, MS_RDONLY);
}

fn mount_with(between: &Between, flags: u64) {
    let options = format!("vers=4.2,port={}", between.port);
    let mounted = try_mount_of(("127.0.0.1", "/"), AT, &options, flags);
    must(mounted, "mount");
}

fn length(name: &str) -> u64 {
    must(fs::metadata(format!("{AT}/{name}")), name).len()
}

/// The answer to one who asked first comes after that to one who asked later,
/// and the file has changed in between.
fn late(beside: &mut Beside, between: &Between) {
    mount(between);
    assert_eq!(length("late"), 4);
    // For so long nobody asks again.
    thread::sleep(Duration::from_millis(3500));
    between.hold(Kind::Attributes);
    let first = thread::spawn(|| length("late"));
    between.wait_held();
    // The server has answered before the file changes.
    thread::sleep(Duration::from_millis(200));
    beside.order("echo much longer > late");
    let text = must(fs::read_to_string(format!("{AT}/late")), "late");
    assert_eq!((&*text, length("late")), ("much longer\n", 12));
    between.release();
    let first = first.join().unwrap();
    assert!([4, 12].contains(&first), "{first} bytes");
    assert_eq!(length("late"), 12, "after an answer that was late");
    let text = must(fs::read_to_string(format!("{AT}/late")), "late");
    assert_eq!(text, "much longer\n");
    must(umount(AT, 0), "umount");
}

/// It takes writes, restarts before they are safe, and has them no more.
fn forgets(beside: &mut Beside, between: &Between) {
    const COUNT: usize = 1_000_000;
    mount_with(between, 0);
    let numbers = numbers(COUNT);
    let file = must(File::create(format!("{AT}/forgotten")), "create");
    between.will_restart();
    thread::scope(|scope| {
        let saved = scope.spawn(|| {
            must(file.write_all_at(&numbers, 0), "write");
            file.sync_all()
        });
        between.restart(|| {
            assert!(!saved.is_finished(), "safe before the server says so");
            let zeros = "size=$(stat -c %s forgotten); : > forgotten; truncate -s $size forgotten";
            beside.order(zeros);
        });
        must(saved.join().unwrap(), "fsync");
    });
    beside.has_numbers("forgotten", COUNT);
    drop(file);
    must(umount(AT, 0), "umount");
}

/// The answers to its calls have no place to go. The client ends the connection
/// before they take much memory, and goes on over another one.
fn calls(between: &Between) {
    mount(between);
    assert_eq!(length("file"), 4);
    let before = between.connections();
    let took = between.flood(Flood::Calls, MOST);
    println!("a server that calls without end: {took:?}");
    assert_eq!(must(fs::metadata(format!("{AT}/d/a")), "d/a").len(), 0);
    assert!(between.connections() > before);
    must(umount(AT, 0), "umount");
}

/// It talks all the time. Its answers are heard all the same, and the client can
/// leave.
fn answers(between: &Between) {
    mount(between);
    assert_eq!(length("file"), 4);
    thread::scope(|scope| {
        let flood = scope.spawn(|| between.flood(Flood::Answers, MOST));
        thread::sleep(Duration::from_millis(500));
        for name in ["d/a", "d/b", "d/c"] {
            let start = Instant::now();
            assert_eq!(length(name), 0);
            let took = start.elapsed();
            assert!(took < MOST / 4, "{name} after {took:?}");
        }
        must(umount(AT, 0), "umount");
        println!(
            "a server that talks without end: {:?}",
            flood.join().unwrap()
        );
    });
}
