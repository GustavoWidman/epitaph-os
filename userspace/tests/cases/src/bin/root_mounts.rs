//! Bind mounts stacked on the root of a chroot.
use cases::namespaces::*;
use cases::raw::{call, Sys};
use std::fs;

fn main() {
    must(unshare(CLONE_NEWNS), "new namespace");
    must(mount("", "/", "", MS_REC | MS_PRIVATE), "private");
    must(fs::create_dir("/tmp/root-mounts"), "mkdir");
    must(mount("none", "/tmp/root-mounts", "tmpfs", 0), "tmpfs");
    must(
        call(Sys::chroot, [c"/tmp/root-mounts".as_ptr() as u64]),
        "chroot",
    );
    must(mount("", "/", "", MS_REC | MS_SHARED), "shared");
    for _ in 0..4 {
        must(mount("/", "/", "", MS_BIND), "bind");
    }
    for _ in 0..4 {
        must(umount("/", 0), "unmount");
    }
}
