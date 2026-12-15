//! The root goes read-only once nothing of a removed file is left on the
//! disk: not while a program has one open, but whoever looked it up before,
//! through this mount or another, and whatever the kernel is doing with it at
//! that moment.

use std::fs::{self, File};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys};

const EBUSY: i32 = 16;
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;

const PATH: &str = "/remount-removed";
/// How often the root goes read-only under the lookups, and how many files
/// come and go before each.
const ROUNDS: usize = 10;
const FILES: usize = 20;
/// How often more to ask for that, a millisecond apart: on Linux a lookup
/// under way holds a removed file for the moment it takes.
const TRIES: usize = 100;

fn remount(flags: u64) -> Result<(), i32> {
    let (root, none) = (text("/"), text("none"));
    let args = [at(&none), at(&root), 0, MS_REMOUNT | flags, 0];
    call(Sys::mount, args).map(drop)
}

fn free_inodes() -> u64 {
    let root = text("/");
    let mut found = [0u64; 15];
    must(
        call(Sys::statfs, [at(&root), found.as_mut_ptr() as u64]),
        "statfs",
    );
    // `f_ffree`, after the type, the block size and three counts of blocks.
    found[6]
}

/// A file with data on the disk and data that is not.
fn file() -> File {
    let mut file = File::create_new(PATH).expect("creating a file");
    file.write_all(&[7; 256 << 10]).expect("writing it");
    file
}

fn main() {
    let held = file();
    fs::remove_file(PATH).expect("removing it");
    drop(File::open("/").map(|root| root.sync_all()));
    expect(
        remount(MS_RDONLY),
        Err(EBUSY),
        "a read-only root with a removed file open",
    );
    fs::write(PATH, "still written").expect("writing the root after that");
    fs::remove_file(PATH).expect("removing the file again");
    drop(held);
    // Earlier tests may have left inodes to free: what is free counts from
    // the first time nothing is left.
    must(remount(MS_RDONLY), "a read-only root with the file closed");
    let free = free_inodes();
    must(remount(0), "a root to write once more");

    looked_up_elsewhere(free);
    looked_up_meanwhile(free);
}

/// The kernel may remember the names a lookup went through, but not keep the
/// file for them once it is removed by its name in another mount of the disk.
fn looked_up_elsewhere(free: u64) {
    const OTHER: &str = "/tmp/remount-other";
    fs::create_dir(OTHER).expect("making a mount point");
    let mounts = fs::read_to_string("/proc/mounts").expect("reading the mounts");
    let device = mounts.lines().find_map(|line| {
        let (device, rest) = line.split_once(' ')?;
        rest.starts_with("/ ext4 ").then(|| text(device))
    });
    let device = device.expect("a disk with the root");
    let (other, ext4) = (text(OTHER), text("ext4"));
    must(
        call(Sys::mount, [at(&device), at(&other), at(&ext4), 0, 0]),
        "mounting the disk once more",
    );
    drop(file());
    fs::metadata(format!("{OTHER}{PATH}")).expect("looking the file up there");
    fs::remove_file(PATH).expect("removing it here");
    let done = remount(MS_RDONLY);
    must(remount(0), "a root to write again");
    must(done, "a read-only root after a lookup in another mount");
    must(call(Sys::umount2, [at(&other), 0]), "umount2");
    fs::remove_dir(OTHER).expect("removing the mount point");
    left_nothing(free, "a lookup in another mount");
}

/// Threads look a file up and sync the disk while another makes and removes
/// it.
fn looked_up_meanwhile(free: u64) {
    extern "C" {
        fn sync();
    }
    let stop = AtomicBool::new(false);
    let stopped = || stop.load(Ordering::Relaxed);
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                while !stopped() {
                    let _ = fs::metadata(PATH);
                }
            });
        }
        scope.spawn(|| {
            while !stopped() {
                // SAFETY: no arguments.
                unsafe { sync() };
            }
        });
        for _ in 0..ROUNDS {
            for _ in 0..FILES {
                drop(file());
                fs::remove_file(PATH).expect("removing it");
            }
            left_nothing(free, "lookups meanwhile");
        }
        stop.store(true, Ordering::Relaxed);
    });
}

/// Makes the root read-only, counts its free inodes, and makes it writable
/// again.
fn left_nothing(free: u64, after: &str) {
    let mut done = remount(MS_RDONLY);
    for _ in 0..TRIES {
        if done != Err(EBUSY) {
            break;
        }
        thread::sleep(Duration::from_millis(1));
        done = remount(MS_RDONLY);
    }
    let left = free_inodes();
    must(remount(0), "a root to write again");
    must(done, &format!("a read-only root after {after}"));
    expect(left, free, &format!("free inodes after {after}"));
}
