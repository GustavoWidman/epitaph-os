//! Data waits for the disk in no more than a part of memory, however many
//! threads write it, and that part is what root sets it to. A filesystem that
//! is unmounted while its data is on the way has all of it when it is mounted
//! again, and a writer that finds no more room on a full one is told so.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::{available, meminfo};

const MIB: usize = 1 << 20;
/// What programs can still have while the test writes.
const LEFT_MIB: usize = 320;
const WRITERS: usize = 4;
/// What each of them writes: together well over the memory that is left.
const EACH_MIB: usize = 100;
/// More than the kernels let wait, a fifth of what is left and what those who
/// are under way add, and less than what is written.
const LIMIT_MIB: u64 = LEFT_MIB as u64 / 2;

/// What one file takes that the settings leave in memory, and by default do
/// not.
const ALONE_MIB: usize = 120;
/// A limit in bytes, what those who are under way may add to it, and what each
/// thread writes with it: together twice as much. Linux has each of them wait
/// often.
const SET_MIB: u64 = 8;
const OVER_MIB: u64 = 24;
const EACH_SET_MIB: usize = 16;

const FILES: &str = "/dirty-limit";
const IMAGE: &str = "/dirty-limit.img";
const ROOT: &str = "/dirty-limit-mount";
const IMAGE_MIB: usize = 160;
const UNMOUNTS: u8 = 3;
/// The data of each: enough for the kernels to begin with it at once.
const UNMOUNT_MIB: usize = 64;

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

/// Takes memory until programs can have no more than [`LEFT_MIB`].
fn take_memory() -> Vec<Vec<u8>> {
    let mut taken = Vec::new();
    while available() / 1024 > LEFT_MIB as u64 {
        taken.push(vec![1; 8 * MIB]);
    }
    taken
}

/// The most data that waited for the disk at once while `run` ran, in MiB.
fn most_dirty(run: impl FnOnce()) -> u64 {
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            let mut most = 0;
            loop {
                // The most is often there at the end, and a fast machine writes
                // a quarter of it between two looks.
                let is_last = over.load(Ordering::Relaxed);
                most = most.max(meminfo("Dirty") / 1024);
                if is_last {
                    break most;
                }
                thread::sleep(Duration::from_millis(5));
            }
        });
        run();
        over.store(true, Ordering::Relaxed);
        watcher.join().unwrap_or_else(|_| fail("the watcher ended"))
    })
}

/// Has `writers` threads write a new file of `mib` MiB each, and returns the
/// most data that waited for the disk at once, in MiB.
fn write_files(writers: usize, mib: usize) -> u64 {
    must(fs::create_dir(FILES), "mkdir");
    let most = most_dirty(|| {
        thread::scope(|scope| {
            for writer in 0..writers {
                scope.spawn(move || {
                    let path = format!("{FILES}/{writer}");
                    let file = must(File::create_new(path), "create");
                    let data = vec![writer as u8 + 1; MIB];
                    for at in 0..mib {
                        must(file.write_all_at(&data, (at * MIB) as u64), "write");
                    }
                });
            }
        });
    });
    must(fs::remove_dir_all(FILES), "remove the files");
    most
}

fn write_beside_others() {
    let most = write_files(WRITERS, EACH_MIB);
    if most > LIMIT_MIB {
        fail(format!("{most} MiB waited for the disk at once"));
    }
}

fn set(name: &str, value: u64) {
    let path = format!("/proc/sys/vm/{name}");
    must(fs::write(&path, format!("{value}\n")), &path);
}

/// The limit that is in force and where writeback begins, in pages.
fn thresholds() -> [u64; 2] {
    let stats = must(fs::read_to_string("/proc/vmstat"), "/proc/vmstat");
    ["nr_dirty_threshold", "nr_dirty_background_threshold"].map(|name| {
        let value = stats.lines().find_map(|line| {
            let (found, value) = line.split_once(' ')?;
            (found == name).then(|| value.parse().ok())?
        });
        value.unwrap_or_else(|| fail(format!("no {name} in /proc/vmstat")))
    })
}

fn write_with_limits_set() {
    set("dirty_background_bytes", SET_MIB / 2 * MIB as u64);
    set("dirty_bytes", SET_MIB * MIB as u64);
    let pages = SET_MIB * MIB as u64 / 4096;
    expect(thresholds(), [pages, pages / 2], "the limits in pages");
    let most = write_files(WRITERS, EACH_SET_MIB);
    if most > SET_MIB + OVER_MIB {
        fail(format!("{most} MiB waited with a limit of {SET_MIB}"));
    }

    set("dirty_background_ratio", 100);
    set("dirty_ratio", 100);
    // What happens to be written back meanwhile is not there at the end.
    let mut most = [0; 5];
    let stays = most.iter_mut().any(|most| {
        must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop caches");
        *most = write_files(1, ALONE_MIB);
        *most >= ALONE_MIB as u64 * 9 / 10
    });
    if !stays {
        fail(format!(
            "without limits {most:?} MiB of {ALONE_MIB} waited for the disk"
        ));
    }
    set("dirty_background_ratio", 10);
    set("dirty_ratio", 20);
}

fn mount() {
    run("disk/mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
}

fn unmount_with_data_on_the_way() {
    let path = format!("{ROOT}/file");
    for byte in 1..=UNMOUNTS {
        mount();
        let data = vec![byte; UNMOUNT_MIB * MIB];
        must(fs::write(&path, &data), "write");
        run("disk/umount", &[ROOT]);
        mount();
        let is_there = must(fs::read(&path), "read") == data;
        expect(is_there, true, "the data is there after an unmount");
        must(fs::remove_file(&path), "remove");
        run("disk/umount", &[ROOT]);
    }
}

fn fill() {
    mount();
    let path = format!("{ROOT}/file");
    let file = must(File::create_new(&path), "create");
    let data = vec![1; MIB];
    let full = (0..2 * IMAGE_MIB).find_map(|at| file.write_all_at(&data, (at * MIB) as u64).err());
    let error = full.map(|err| err.kind());
    expect(
        error,
        Some(ErrorKind::StorageFull),
        "the error of a full disk",
    );
    must(file.sync_all(), "fsync on a full disk");
    drop(file);
    run("disk/umount", &[ROOT]);
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    run("bin/truncate", &["-s", &format!("{IMAGE_MIB}M"), IMAGE]);
    run("disk/mkfs.ext4", &["-q", "-F", "-b", "4096", IMAGE]);
    let taken = take_memory();
    write_beside_others();
    write_with_limits_set();
    unmount_with_data_on_the_way();
    fill();
    drop(taken);
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "remove the image");
}
