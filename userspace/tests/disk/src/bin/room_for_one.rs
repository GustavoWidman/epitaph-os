//! Programs that write most of what a filesystem has, remove it and write it
//! again never run out of room, also while the kernel writes a removed file to
//! the disk: who needs its blocks waits for that. So do two who need them at
//! once, and one that a freeze waits for meanwhile. Another thread has the
//! filesystem written out all the time, so that most files are on their way to
//! the disk when they are removed. Linux gives up once in a while.

use std::fs::{self, File};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys, ENOSPC};
use cases::turns::is_epitaph;

const IMAGE: &str = "/room-for-one.img";
const ROOT: &str = "/room-for-one";
const PIECE: usize = 1 << 20;
/// Three quarters of what the filesystem has.
const PIECES: usize = 72;
const TIME: Duration = Duration::from_secs(2);
const FIFREEZE: u64 = 0xc004_5877;
const FITHAW: u64 = 0xc004_5878;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

/// Writes a file of `pieces` and removes it. Whether there was room.
fn write(name: &str, pieces: usize) -> bool {
    let path = format!("{ROOT}/{name}");
    let piece = vec![1; PIECE];
    let mut file = must(File::create_new(&path), "create");
    let written = (0..pieces).try_for_each(|_| file.write_all(&piece));
    drop(file);
    must(fs::remove_file(&path), "remove");
    written.is_ok()
}

/// Repeats `writes`, which counts the files without room, while another
/// thread repeats `other` on the root.
fn repeat(what: &str, other: impl Fn(u64) + Sync, writes: impl Fn(&AtomicU32)) {
    let start = Instant::now();
    let (failed, over, mut rounds) = (AtomicU32::new(0), AtomicBool::new(false), 0);
    let root = must(File::open(ROOT), "open the root");
    thread::scope(|scope| {
        scope.spawn(|| {
            while !over.load(Ordering::Relaxed) {
                other(root.as_raw_fd() as u64);
            }
        });
        while start.elapsed() < TIME {
            writes(&failed);
            rounds += 1;
        }
        over.store(true, Ordering::Relaxed);
    });
    let failed = failed.into_inner();
    // Linux waits for a few commits at most, and once in a while the blocks of
    // a removed file come with a later one.
    if is_epitaph() || failed > rounds / 10 {
        let what = format!("{what}: files without room in {rounds} rounds");
        expect(failed, 0, &what);
    }
}

fn count(failed: &AtomicU32, has_room: bool) {
    failed.fetch_add(u32::from(!has_room), Ordering::Relaxed);
}

fn one(failed: &AtomicU32) {
    count(failed, write("file", PIECES));
}

/// One file, then two at once that need the blocks it had.
fn two(failed: &AtomicU32) {
    one(failed);
    thread::scope(|scope| {
        for name in ["left", "right"] {
            scope.spawn(move || count(failed, write(name, PIECES / 2)));
        }
    });
}

fn write_out(root: u64) {
    let done = call(Sys::syncfs, [root]);
    // Linux may find no room to say where a file lies that it has written.
    if is_epitaph() || done != Err(ENOSPC) {
        must(done, "syncfs");
    }
    thread::sleep(Duration::from_millis(1));
}

fn freeze(root: u64) {
    must(call(Sys::ioctl, [root, FIFREEZE, 0, 0]), "freeze");
    must(call(Sys::ioctl, [root, FITHAW, 0, 0]), "thaw");
    thread::sleep(Duration::from_millis(20));
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    run("bin/truncate", &["-s", "112M", IMAGE]);
    let options = ["-q", "-F", "-b", "4096", "-J", "size=4", IMAGE];
    run("disk/mkfs.ext4", &options);
    run("disk/mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    repeat("one", write_out, one);
    repeat("two", write_out, two);
    repeat("one beside freezes", freeze, one);
    run("disk/umount", &[ROOT]);
    run("disk/e2fsck", &["-fn", IMAGE]);
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "remove the image");
}
