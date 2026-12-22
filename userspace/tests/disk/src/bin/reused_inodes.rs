//! The inode of a removed file serves the next one at once, on a filesystem
//! that has no other left. Nothing of the old file may show in the new one, in
//! memory or on the disk after a crash, and one that somebody still has is
//! nobody else's.

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::handles::Handle;
use cases::identity::{expect, must};
use cases::memory::{Region, MAP_SHARED, PROT_READ};
use cases::raw::{at, call, text, Sys, CWD};
use cases::turns::is_epitaph;

const IMAGE: &str = "/reused-inodes.img";
const COPY: &str = "/reused-inodes-copy.img";
const ROOT: &str = "/reused-inodes";
const PAGE: usize = 4096;
const FILES: usize = 1000;
const ROUNDS: usize = 8;
const ENOMEM: i32 = 12;
const ESTALE: i32 = 116;
const O_TMPFILE: u64 = 0o20000000
    | if cfg!(target_arch = "aarch64") {
        0o40000
    } else {
        0o200000
    };
const O_RDWR: u64 = 2;
const AT_EMPTY_PATH: u64 = 0x1000;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

fn path(name: &str) -> String {
    format!("{ROOT}/{name}")
}

fn inode_of(file: &File) -> u64 {
    must(file.metadata(), "stat").ino()
}

fn read(path: &str) -> Vec<u8> {
    must(fs::read(path), path)
}

/// Removes a file with data that never reached the disk, and syncs a shorter
/// one with its inode. The disk as it is then holds the second whole.
fn after_a_crash(root: &File) {
    for round in 0..ROUNDS {
        let (old, new) = (path("old"), path("new"));
        let len = 1 + round * 3 * PAGE / 2;
        let first = must(File::create_new(&old), "create");
        must(first.write_all_at(&vec![1; 9 * PAGE + 5], 0), "write");
        let inode = inode_of(&first);
        let (handle, _) = must(Handle::of(&old, 0), "name_to_handle_at");
        drop(first);
        must(fs::remove_file(&old), "remove");
        let stale = handle.open(root).map(drop);
        expect(stale, Err(ESTALE), "the handle of a removed file");

        let second = must(File::create_new(&new), "create");
        expect(inode_of(&second), inode, "the only inode there is");
        let stale = handle.open(root).map(drop);
        expect(stale, Err(ESTALE), "the handle of the inode's file before");
        expect(
            must(second.metadata(), "stat").len(),
            0,
            "a new file's size",
        );
        must(second.write_all_at(&vec![2; len], 0), "write");
        must(second.sync_all(), "fsync");
        must(fs::copy(IMAGE, COPY), "copy the disk");
        expect(read(&new) == vec![2; len], true, "the new file");

        let there = format!("{ROOT}-copy");
        must(fs::create_dir(&there), "mkdir");
        run("mount", &["-t", "ext4", "-o", "loop", COPY, &there]);
        let kept = read(&format!("{there}/new"));
        expect(kept == vec![2; len], true, "the new file after a crash");
        let gone = fs::metadata(format!("{there}/old")).is_err();
        expect(gone, true, "the old file is gone after a crash");
        run("umount", &[&there]);
        run("e2fsck", &["-fn", COPY]);
        must(fs::remove_dir(&there), "rmdir");
        must(fs::remove_file(COPY), "remove the copy");
        drop(second);
        must(fs::remove_file(&new), "remove");
    }
}

/// A removed file that only a mapping has keeps its data and its inode.
fn mapped() {
    let old = must(File::create_new(path("old")), "create");
    must(old.write_all_at(&[3; 4 * PAGE], 0), "write");
    let map = Region::map(4, PROT_READ, MAP_SHARED, old.as_raw_fd());
    let map = must(map, "mmap");
    drop(old);
    must(fs::remove_file(path("old")), "remove");
    if let Ok(new) = File::create_new(path("new")) {
        fail(format!("inode {} has two files", inode_of(&new)));
    }
    expect(map.first_bytes(), vec![3; 4], "the mapped file");
    map.unmap(0..4);
}

/// The inode that a thread has open, and the turn that made its file.
type Held = Mutex<Option<(u64, u64)>>;

/// Checks that `file` holds what the file of turn `n` was given, or nothing
/// yet, for a little while, in which `held` names it.
fn is_of_turn(mut file: File, n: u64, how: &str, held: &Held) {
    let tell = |what| *held.lock().expect("no thread panics") = what;
    tell(Some((inode_of(&file), n)));
    for _ in 0..3 {
        let mut bytes = Vec::new();
        must(file.read_to_end(&mut bytes), "read");
        if !bytes.is_empty() && bytes != n.to_le_bytes() {
            fail(format!("{how}: file {n} holds {bytes:?}"));
        }
        must(std::io::Seek::rewind(&mut file), "seek");
        thread::yield_now();
    }
    tell(None);
}

/// One thread makes and removes files, while others get at each by its name,
/// its handle and its descriptor in /proc, and give names to files that have
/// none.
fn found_again(root: &File) {
    let end = Instant::now() + Duration::from_secs(2);
    let is_over = || Instant::now() >= end;
    let turn = AtomicU64::new(0);
    let last: Mutex<Option<(u64, Handle)>> = Mutex::new(None);
    let held: [Held; 2] = [const { Mutex::new(None) }; 2];
    // A file just made, in `turn` or in none, has no inode of an open one.
    let check_new = |file: &File, turn: Option<u64>| {
        let ino = inode_of(file);
        for held in &held {
            let held = *held.lock().expect("no thread panics");
            if held.is_some_and(|(open, of)| open == ino && Some(of) != turn) {
                fail(format!("inode {ino} has two files"));
            }
        }
    };
    let found = [const { AtomicUsize::new(0) }; 3];
    let count = |what: usize| found[what].fetch_add(1, Ordering::Relaxed);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !is_over() {
                let n = turn.fetch_add(1, Ordering::SeqCst) + 1;
                let name = path(&format!("file-{n}"));
                // The others may have every inode.
                let Ok(file) = File::create_new(&name) else {
                    continue;
                };
                check_new(&file, Some(n));
                must(file.write_all_at(&n.to_le_bytes(), 0), "write");
                drop(file);
                let (handle, _) = must(Handle::of(&name, 0), "name_to_handle_at");
                *last.lock().expect("no thread panics") = Some((n, handle));
                must(fs::remove_file(&name), "remove");
            }
        });
        scope.spawn(|| {
            while !is_over() {
                let known = *last.lock().expect("no thread panics");
                let Some((n, handle)) = known else {
                    continue;
                };
                match handle.open(root) {
                    Ok(file) => {
                        count(0);
                        is_of_turn(file, n, "by handle", &held[0]);
                    }
                    // What Linux says while another file is made with the inode.
                    Err(ENOMEM) if !is_epitaph() => {}
                    Err(errno) => expect(errno, ESTALE, "open_by_handle_at"),
                }
            }
        });
        scope.spawn(|| {
            while !is_over() {
                let n = turn.load(Ordering::SeqCst);
                let file = match File::open(path(&format!("file-{n}"))) {
                    Ok(file) => file,
                    Err(err) => {
                        expect(err.kind(), ErrorKind::NotFound, "open by name");
                        continue;
                    }
                };
                let again = File::open(format!("/proc/self/fd/{}", file.as_raw_fd()));
                drop(file);
                count(1);
                is_of_turn(must(again, "open in /proc"), n, "by descriptor", &held[1]);
            }
        });
        scope.spawn(|| {
            let (dir, name) = (text(ROOT), path("linked"));
            let (empty, to) = (text(""), text(&name));
            for n in 1u64.. {
                if is_over() {
                    break;
                }
                let Ok(fd) = call(Sys::openat, [CWD, at(&dir), O_TMPFILE | O_RDWR, 0o600]) else {
                    continue;
                };
                // SAFETY: a new descriptor.
                let file = unsafe { File::from_raw_fd(fd as i32) };
                check_new(&file, None);
                must(file.write_all_at(&n.to_le_bytes(), 0), "write");
                let args = [fd, at(&empty), CWD, at(&to), AT_EMPTY_PATH];
                must(call(Sys::linkat, args), "linkat");
                drop(file);
                let linked = must(File::open(&name), "open");
                is_of_turn(linked, n, "by its new name", &Mutex::new(None));
                count(2);
                must(fs::remove_file(&name), "remove");
            }
        });
    });
    let found = found.map(AtomicUsize::into_inner);
    println!(
        "found by handle, descriptor and new name: {found:?} of {}",
        turn.into_inner()
    );
    if found[1] == 0 || found[2] == 0 {
        fail(format!("files found again: {found:?}"));
    }
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(16 << 20), "the image's size");
    drop(image);
    run("mkfs.ext4", &["-q", "-F", "-b", "4096", "-N", "64", IMAGE]);
    run("mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    let root = must(File::open(ROOT), "open");
    let made = (0..FILES).take_while(|i| File::create_new(path(&format!("{i}"))).is_ok());
    let made = made.count();
    must(fs::remove_file(path("0")), "remove");
    after_a_crash(&root);
    mapped();
    // A few inodes for the threads to pass around.
    for i in 1..made.min(6) {
        must(fs::remove_file(path(&format!("{i}"))), "remove");
    }
    must(root.sync_all(), "fsync");
    found_again(&root);
    drop(root);
    run("umount", &[ROOT]);
    run("e2fsck", &["-fn", IMAGE]);
}
