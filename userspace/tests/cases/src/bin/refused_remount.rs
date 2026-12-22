//! A remount that may not lift the flags a mount is locked with leaves the
//! file system as it was, too.

use std::fs::{self, File};
use std::os::fd::AsRawFd;

use cases::identity::{expect, must};
use cases::namespaces::*;
use cases::raw::{call, Sys, EPERM};
use cases::sys;

const PLACE: &str = "/tmp/refused_remount";

/// The options of the file system at [`PLACE`], apart from the mount's.
fn options() -> String {
    let table = must(fs::read_to_string("/proc/self/mountinfo"), "mountinfo");
    let line = table.lines().rfind(|line| line.contains(PLACE));
    let options = line.and_then(|line| line.rsplit(' ').next());
    options.unwrap_or_default().to_string()
}

fn main() {
    inside(0, || {
        must(fs::create_dir_all(PLACE), PLACE);
        let kept = MS_RDONLY | MS_NOSUID;
        must(mount("tmpfs", PLACE, "tmpfs", kept), "a tmpfs");
        let before = options();
        expect(before.starts_with("ro"), true, "a file system to read");

        let (here, there) = turns();
        let child = sys::spawn(|| {
            must(unshare(CLONE_NEWUSER | CLONE_NEWNS), "unshare");
            there.pass();
            0
        });
        here.take();
        let mine = must(File::open("/proc/self/ns/mnt"), "a namespace");
        must(
            enter(&format!("/proc/{child}/ns/mnt"), CLONE_NEWNS),
            "setns",
        );
        for flags in [0, MS_NOSUID, MS_RDONLY] {
            let changed = mount("", PLACE, "", MS_REMOUNT | flags);
            expect(changed, Err(EPERM), &format!("a remount with {flags:#x}"));
            expect(options(), before.clone(), "the file system");
        }
        must(mount("", PLACE, "", MS_REMOUNT | kept), "the same flags");
        let back = [mine.as_raw_fd() as u64, CLONE_NEWNS];
        must(call(Sys::setns, back), "setns back");
        must(
            mount("", PLACE, "", MS_REMOUNT),
            "a remount where it is not locked",
        );
        expect(options().starts_with("rw"), true, "a file system to write");
        here.give();
        expect(sys::wait(child), 0, "how the child ended");
        must(umount(PLACE, MNT_DETACH), "umount");
    });
}
