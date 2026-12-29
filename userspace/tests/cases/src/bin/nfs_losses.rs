//! Changes that an NFS server never gets, as it is away for longer than the
//! mount waits: every program that could hear of it does, the kernel's log says
//! so if none is left, and files are what the server has. A mount that waits for
//! longer loses nothing. The server is Linux on a machine beside.
//!
//! It is away once. Each part of the test is a process that prepares its file,
//! waits for that, and goes on with the server after it.

use std::fs::{self, File, OpenOptions};
use std::os::fd::IntoRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use cases::autofs::{Autofs, Visitor, MISSING};
use cases::fail;
use cases::kernel_log::KernelLog;
use cases::namespaces::{must, umount};
use cases::nfs_beside::{
    error, numbers, serve, serves, try_mount, try_mount_of, Beside, AT, SERVER,
};
use cases::nfs_use::{same, Mapped, ACTIMEO};
use cases::raw::{call, Sys};
use cases::supervise::until;
use cases::sys;
use cases::turns::is_epitaph;

const ENOENT: i32 = 2;
const EIO: i32 = 5;
const PAGE: usize = 4096;
/// Each part that is ready for the server to go has a file here.
const READY: &str = "/tmp/nfs_ready";
/// The file that is there once the server is away.
const AWAY: &str = "/tmp/nfs_away";
/// How long a client may take to notice that its server is back.
const BACK: Duration = Duration::from_secs(60);

fn at(name: &str) -> String {
    format!("{AT}/{name}")
}

fn main() {
    if serves() {
        return serve();
    }
    let mut beside = Beside::find();
    must(fs::create_dir_all(AT), AT);
    if !is_epitaph() {
        // Changes go out after five seconds, as they do on Epitaph.
        for name in ["dirty_expire_centisecs", "dirty_writeback_centisecs"] {
            must(fs::write(format!("/proc/sys/vm/{name}"), "500"), name);
        }
    }
    mount(&soft());
    let mut parts: Vec<fn()> = vec![
        patient,
        by_fsync,
        by_write,
        by_close,
        by_mapping,
        unmounted,
        behind_autofs,
    ];
    if is_epitaph() {
        parts.push(by_nobody);
    }
    must(fs::create_dir_all(READY), READY);
    let parts: Vec<_> = parts
        .into_iter()
        .map(|part| {
            sys::spawn(|| {
                part();
                0
            })
        })
        .collect();
    until("all parts ready", || {
        must(fs::read_dir(READY), READY).count() == parts.len()
    });
    // It takes half of a second to go. Changes go to the server after five
    // seconds, and a mount gives up 2.4 seconds later.
    let seconds = if is_epitaph() { 11 } else { 33 };
    beside.order(&format!("silent {seconds}"));
    thread::sleep(Duration::from_millis(500));
    must(fs::write(AWAY, ""), AWAY);
    let failed = parts
        .into_iter()
        .filter(|&part| sys::exit_code(sys::wait(part)) != Some(0));
    if failed.count() > 0 {
        fail("a part failed");
    }
    must(umount(AT, 0), "umount");
    mount(&format!("vers=4.2,{ACTIMEO}"));
    expired(&mut beside);
    must(umount(AT, 0), "umount");
}

/// Says that this part is ready, and waits until the server is away.
fn away() {
    let ready = format!("{READY}/{}", std::process::id());
    must(fs::write(&ready, ""), &ready);
    until("the server is away", || Path::new(AWAY).exists());
}

/// Such a mount gives up after 2.4 seconds.
fn soft() -> String {
    format!("vers=4.2,soft,timeo=6,retrans=3,{ACTIMEO}")
}

fn mount(options: &str) {
    must(try_mount("/", options, 0), options);
}

fn open(path: &str) -> File {
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create(true);
    must(options.open(path), path)
}

/// A file with a page of `o` that the server has.
fn saved(path: &str) -> File {
    let file = open(path);
    must(file.write_all_at(&[b'o'; PAGE], 0), "write");
    must(file.sync_all(), "fsync");
    file
}

/// Linux waits until its connection counts as dead as well, and tries another
/// one: so many times as long.
fn longer() -> u32 {
    if is_epitaph() {
        1
    } else {
        3
    }
}

/// The longest that somebody may take to hear of it. Changes go out after five
/// seconds.
fn most() -> Duration {
    Duration::from_secs(12) * longer()
}

/// Waits until the mount goes on with the server.
fn back() {
    let start = Instant::now();
    let mut names = (0..).map(|turn| at(&format!("back_{turn}")));
    while names
        .next()
        .is_some_and(|name| error(fs::metadata(name)) != ENOENT)
    {
        if start.elapsed() > BACK {
            fail("the server is there again, and the mount does not go on");
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Fails the test unless `wait`, which ends once the server was away for too
/// long, took about as long as that.
fn in_time<T>(what: &str, wait: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = wait();
    let took = start.elapsed();
    println!("{what}: {took:?}");
    if took > most() {
        fail(format!("{what} took {took:?}"));
    }
    result
}

fn close(file: File) -> i32 {
    call(Sys::close, [file.into_raw_fd() as u64])
        .err()
        .unwrap_or(0)
}

/// Fails the test unless `name` is the same here and at the server: a page of
/// `o`, or that with some of the changes that nobody confirmed. Those that were
/// on their way as the client gave up may still arrive.
fn is_as_there(beside: &mut Beside, name: &str) {
    let there = beside.order(&format!("cat {name}"));
    let here = must(fs::read(at(name)), name);
    let shown = must(fs::metadata(at(name)), name).len();
    assert_eq!(shown, here.len() as u64, "{name}");
    same(name, &here, there.as_bytes());
    assert!(here.len() >= PAGE, "{name}: {} bytes", here.len());
    let changed = here.iter().filter(|&&byte| byte != b'o').count();
    assert!(here.iter().all(|byte| b"ox".contains(byte)), "{name}");
    println!("{name}: {} bytes, {changed} of them changed", here.len());
}

/// Makes the file what [`saved`] left.
fn save_again(file: &File) {
    must(file.write_all_at(&[b'o'; PAGE], 0), "a write after that");
    must(file.set_len(PAGE as u64), "ftruncate");
    must(file.sync_all(), "an fsync after that");
}

/// Fails the test unless `name` is a page of `o` here and at the server.
fn is_as_saved(beside: &mut Beside, name: &str) {
    let there = beside.order(&format!("stat -c %s {name}; tr -d o < {name}"));
    assert_eq!(there, format!("{PAGE}\n"), "{name} at the server");
    assert_eq!(must(fs::metadata(at(name)), name).len(), PAGE as u64);
    let here = must(fs::read(at(name)), name);
    same(name, &here, &[b'o'; PAGE]);
}

/// The server comes back before this mount gives up.
fn patient() {
    const COUNT: usize = 1_000_000;
    let mut beside = Beside::again();
    let on = "/tmp/nfs_patient";
    must(fs::create_dir_all(on), on);
    // On Linux the mounts of one version share a connection and its patience.
    let options = format!("vers=4.1,soft,timeo=600,retrans=3,{ACTIMEO}");
    must(try_mount_of((SERVER, "/"), on, &options, 0), &options);
    let numbers = numbers(COUNT);
    let file = open(&format!("{on}/patient"));
    let half = numbers.len() / 2;
    must(file.write_all_at(&numbers[..half], 0), "write");
    away();
    for (turn, piece) in numbers[half..].chunks(1 << 16).enumerate() {
        must(
            file.write_all_at(piece, (half + (turn << 16)) as u64),
            "write",
        );
    }
    must(file.sync_all(), "fsync");
    assert_eq!(close(file), 0);
    beside.has_numbers("patient", COUNT);
    must(umount(on, 0), "umount");
}

/// Each opening hears of it from its own `fsync`, once, and goes on with what
/// the server has.
fn by_fsync() {
    let mut beside = Beside::again();
    let first = saved(&at("fsync"));
    let second = open(&at("fsync"));
    away();
    must(first.write_all_at(&[b'x'; 40 * PAGE], 0), "write");
    let heard = in_time("fsync without a server", || error(first.sync_all()));
    assert_eq!(heard, EIO);
    back();
    assert_eq!(error(second.sync_all()), EIO, "the other opening");
    is_as_there(&mut beside, "fsync");
    for file in [&first, &second] {
        save_again(file);
    }
    assert_eq!((close(first), close(second)), (0, 0));
    is_as_saved(&mut beside, "fsync");
}

/// One that never asks for its changes to be safe hears of it when it writes
/// more. Linux takes all writes, and only an `fsync` fails.
fn by_write() {
    let file = saved(&at("write"));
    let other = open(&at("write"));
    away();
    let start = Instant::now();
    let mut offset = PAGE as u64;
    let heard = loop {
        let written = error(file.write_all_at(&[b'x'; PAGE], offset));
        offset += PAGE as u64;
        // They go to the server after five seconds.
        if written != 0 || start.elapsed() > Duration::from_secs(12) {
            break written;
        }
        thread::sleep(Duration::from_millis(20));
    };
    println!("a write returned {heard} after {:?}", start.elapsed());
    match is_epitaph() {
        true => assert_eq!(heard, EIO),
        false => assert_eq!((heard, error(file.sync_all())), (0, EIO)),
    }
    back();
    println!(
        "fsync after a write that failed: {}",
        error(file.sync_all())
    );
    must(file.sync_all(), "an fsync after that");
    println!(
        "the write of another: {}",
        error(other.write_all_at(b"o", 0))
    );
    must(other.write_all_at(b"o", 0), "a write after that");
    drop((file, other));
    must(fs::remove_file(at("write")), "unlink");
}

/// `close` tells of it, for each descriptor.
fn by_close() {
    let mut beside = Beside::again();
    let file = saved(&at("close"));
    let copy = must(file.try_clone(), "dup");
    away();
    must(file.write_all_at(&[b'x'; 2 * PAGE], 0), "write");
    assert_eq!(in_time("close without a server", || close(copy)), EIO);
    println!("the close of the other descriptor: {}", close(file));
    back();
    is_as_there(&mut beside, "close");
    // Many a program takes no notice of what `close` says, so one who opens the
    // file later hears of it as well, once.
    let later = open(&at("close"));
    assert_eq!(error(later.sync_all()), EIO, "one who opened it later");
    save_again(&later);
    save_again(&open(&at("close")));
    is_as_saved(&mut beside, "close");
}

/// `msync` tells of what went through a mapping, whose pages are the server's
/// after that.
fn by_mapping() {
    let mut beside = Beside::again();
    let file = saved(&at("mapping"));
    let map = Mapped::new(&file, PAGE);
    assert_eq!(close(file), 0);
    away();
    map.put(7, b"xxx");
    let heard = in_time("msync without a server", || map.try_sync());
    assert_eq!(heard, Err(EIO));
    back();
    is_as_there(&mut beside, "mapping");
    let mut bytes = [0; PAGE];
    map.get(0, &mut bytes);
    let there = beside.order("cat mapping");
    same("what is mapped", &bytes, there.as_bytes());
    map.put(7, b"ooo");
    map.sync();
    is_as_saved(&mut beside, "mapping");
}

/// Waits for the line in the kernel's log about the file with number `ino`.
fn is_logged(log: &mut KernelLog, ino: u64) {
    let wanted = format!("inode number {ino} are lost");
    let start = Instant::now();
    loop {
        let mut lines = log.by_ref().filter(|line| line.starts_with("nfs: "));
        if let Some(line) = lines.find(|line| line.contains(&wanted)) {
            return println!("{line}");
        }
        if start.elapsed() > most() {
            fail(format!("no line with {wanted:?}"));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// The program was killed, or had only a mapping, so nobody is left to hear of
/// it.
fn by_nobody() {
    let mut beside = Beside::again();
    let mut log = KernelLog::from_now();
    let file = saved(&at("nobody"));
    let ino = must(file.metadata(), "fstat").ino();
    drop(file);
    let child = sys::spawn(|| {
        let file = open(&at("nobody"));
        away();
        must(file.write_all_at(&[b'x'; 9 * PAGE], 0), "write");
        must(call(Sys::kill, [std::process::id() as u64, 9]), "kill");
        1
    });
    assert_eq!(sys::term_signal(sys::wait(child)), Some(9));
    back();
    is_logged(&mut log, ino);
    is_as_there(&mut beside, "nobody");
}

/// An unmount ends without the server.
fn unmounted() {
    let mut beside = Beside::again();
    let mut log = KernelLog::from_now();
    let on = "/tmp/nfs_unmounted";
    must(fs::create_dir_all(on), on);
    let mut options = soft();
    if !is_epitaph() {
        // It would use the pages of the other mounts, which go on.
        options += ",nosharecache";
    }
    must(try_mount_of((SERVER, "/"), on, &options, 0), &options);
    let file = saved(&format!("{on}/unmounted"));
    let ino = must(file.metadata(), "fstat").ino();
    let map = Mapped::new(&file, PAGE);
    drop(file);
    away();
    map.put(0, b"xxx");
    drop(map);
    in_time("umount without a server", || must(umount(on, 0), "umount"));
    if is_epitaph() {
        is_logged(&mut log, ino);
    }
    let there = beside.order("tr -d o < unmounted");
    assert!(["", "xxx"].contains(&&*there), "{there:?}");
}

/// The mount is one that comes when somebody goes there. Its user hears of the
/// loss, it goes without the server, nobody waits for good for the next one, and
/// that is there once the server is back.
fn behind_autofs() {
    const AUTO: &str = "/tmp/nfs_auto";
    // The first process of a machine and its children may be in none.
    must(call(Sys::setpgid, [0, 0]), "setpgid");
    must(fs::create_dir_all(AUTO), AUTO);
    let autofs = Autofs::new(AUTO);
    let name = format!("{AUTO}/auto");
    let mount = || try_mount_of((SERVER, "/"), AUTO, &soft(), 0);
    let writer = autofs.visitor(|| {
        let file = must(File::create(&name), "create");
        must(file.write_all_at(&[b'o'; PAGE], 0), "write");
        must(file.sync_all(), "fsync");
        away();
        must(file.write_all_at(&[b'x'; 300 * PAGE], 0), "write");
        Err(close(file))
    });
    let request = autofs.expect(MISSING, "a mount");
    must(mount(), "mount");
    autofs.ready(&request);
    until("the server is away", || Path::new(AWAY).exists());
    let result = |visitor: &Visitor| loop {
        if let Some(result) = visitor.result() {
            break result;
        }
        thread::sleep(Duration::from_millis(5));
    };
    let heard = in_time("close behind autofs", || result(&writer));
    assert_eq!(heard, Err(EIO));
    in_time("umount behind autofs", || must(umount(AUTO, 0), "umount"));
    let reader = |autofs: &Autofs| {
        autofs.visitor(|| match fs::read(&name) {
            Ok(bytes) => {
                let is_one = bytes.len() >= PAGE && bytes.iter().all(|byte| b"ox".contains(byte));
                Err(if is_one { 0 } else { 255 })
            }
            Err(err) => Err(error::<()>(Err(err))),
        })
    };
    let start = Instant::now();
    let mut failed = 0;
    loop {
        let visitor = reader(&autofs);
        let request = autofs.expect(MISSING, "another mount");
        match in_time("a mount", mount) {
            Ok(_) => {
                autofs.ready(&request);
                // The client of Linux has its files back first, for all mounts.
                let read = match is_epitaph() {
                    true => visitor.finish("the mount is there"),
                    false => in_time("a file of it", || result(&visitor)),
                };
                must(read, "a file of it");
                break;
            }
            Err(err) => {
                failed += 1;
                autofs.fail(&request, err);
                assert!(visitor.finish("no mount").is_err());
            }
        }
        assert!(start.elapsed() < BACK, "no mount after {failed} attempts");
    }
    assert!(failed > 0, "a mount without a server");
    must(umount(AUTO, 0), "umount");
}

/// The server forgot its client, whose lease was over, with changes that it does
/// not have. They get there, unless the file is gone.
fn expired(beside: &mut Beside) {
    let kept = saved(&at("kept"));
    let gone = saved(&at("gone"));
    assert!(Path::new(&at("gone")).exists());
    must(kept.write_all_at(b"kept", 0), "write");
    must(gone.write_all_at(b"gone", 0), "write");
    beside.order("rm gone");
    beside.order("expire");
    must(kept.sync_all(), "fsync after the lease was over");
    assert_eq!(beside.order("tr -d o < kept"), "kept");
    assert_eq!(error(gone.sync_all()), EIO, "a file that is gone");
    println!("after that: {}", error(gone.write_all_at(b"gone", 0)));
}
