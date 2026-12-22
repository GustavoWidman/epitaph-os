//! Mount namespaces in a line, each kept by nothing but a mount in the one
//! before it, that go all at once: anybody can make them in a user namespace
//! of their own, and more than a call for each would leave room for on a
//! kernel stack.

use std::fs::File;
use std::os::fd::AsRawFd;

use cases::namespaces::{inside, mount, must, unshare, CLONE_NEWNS, CLONE_NEWUSER, MS_BIND};
use cases::raw::{call, Sys};

const NAMESPACES: usize = 1000;

/// The file of the mount namespace that the test is in.
fn own() -> File {
    must(File::open("/proc/self/ns/mnt"), "the namespace's file")
}

fn enter(namespace: &File) {
    let to = namespace.as_raw_fd() as u64;
    must(call(Sys::setns, [to, CLONE_NEWNS]), "setns");
}

fn main() {
    inside(CLONE_NEWUSER, || {
        let first = own();
        let mut last = own();
        for _ in 1..NAMESPACES {
            must(unshare(CLONE_NEWNS), "a namespace");
            let next = own();
            enter(&last);
            let file = format!("/proc/self/fd/{}", next.as_raw_fd());
            must(mount(&file, "/proc/version", "", MS_BIND), "a mount");
            enter(&next);
            last = next;
        }
        // The test is in the last one, which keeps none.
        drop(last);
        drop(first);
    });
}
