//! Threads that change the names of the same directories, of the disk's
//! filesystem and of an overlay on it. On ext4 it is frozen now and then
//! meanwhile.

use std::ffi::{c_int, c_ulong};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use cases::identity::must;
use cases::{name_storm, overlays::Layers};

const FIFREEZE: c_ulong = 0xc004_5877;
const FITHAW: c_ulong = 0xc004_5878;

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

fn control(root: &File, request: c_ulong) -> io::Result<()> {
    // SAFETY: the kernel does not look at the argument.
    match unsafe { ioctl(root.as_raw_fd(), request, 0) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn freezes(over: &AtomicBool) {
    let root = must(File::open("/"), "opening the root");
    while !over.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(40));
        must(control(&root, FIFREEZE), "FIFREEZE");
        thread::sleep(Duration::from_millis(5));
        must(control(&root, FITHAW), "FITHAW");
    }
}

fn main() {
    let beside = match disk::is_on_cairn() {
        true => |_: &AtomicBool| {},
        false => freezes,
    };
    name_storm::run("/name-storm", beside);
    let layers = Layers::new("/name-storm-layers");
    layers.mount("");
    name_storm::run(&layers.at("merged/storm"), beside);
    layers.unmount();
}
