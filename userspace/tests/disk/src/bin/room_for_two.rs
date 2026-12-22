//! Two programs that write or reserve a file and remove it, over and over, on
//! a filesystem with room for both files at any time, never run out of it:
//! what a removal frees comes back with a commit, and who needs it waits for
//! one.

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, Sys};

const IMAGE: &str = "/room-for-two.img";
const ROOT: &str = "/room-for-two";
/// A quarter of what the filesystem has.
const LEN: usize = 8 << 20;
const TIME: Duration = Duration::from_secs(4);

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

/// Has `fill` give new files their blocks until the time is over, and counts
/// those and the ones that found no room.
fn repeat(name: &str, fill: impl Fn(&File) -> bool, counts: &[AtomicU32; 2]) {
    let path = format!("{ROOT}/{name}");
    let start = Instant::now();
    while start.elapsed() < TIME {
        let file = must(File::create_new(&path), "create");
        counts[usize::from(!fill(&file))].fetch_add(1, Ordering::Relaxed);
        drop(file);
        must(fs::remove_file(&path), "remove");
    }
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    run("bin/truncate", &["-s", "40M", IMAGE]);
    run("disk/mkfs.ext4", &["-q", "-F", "-b", "4096", IMAGE]);
    run("disk/mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    let bytes = vec![1; LEN];
    let write = |file: &File| file.write_all_at(&bytes, 0).is_ok();
    let reserve = |file: &File| {
        let args = [file.as_raw_fd() as u64, 0, 0, LEN as u64];
        call(Sys::fallocate, args).is_ok()
    };
    let counts = [const { AtomicU32::new(0) }; 2];
    thread::scope(|scope| {
        scope.spawn(|| repeat("written", write, &counts));
        scope.spawn(|| repeat("reserved", reserve, &counts));
    });
    let [made, failed] = counts.map(AtomicU32::into_inner);
    expect(failed, 0, &format!("files without room beside {made}"));
    run("disk/umount", &[ROOT]);
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "remove the image");
}
