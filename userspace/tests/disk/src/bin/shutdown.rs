//! `EXT4_IOC_SHUTDOWN` on a filesystem in a loop device: files can be neither
//! read nor changed after it, and the next mount finds what the caller had
//! written last, as after a power cut.

use std::ffi::{c_int, c_ulong};
use std::fmt::Debug;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};

const EXT4_IOC_SHUTDOWN: c_ulong = 0x8004_587d;
const EPERM: i32 = 1;
const EIO: i32 = 5;
const EINVAL: i32 = 22;
const ENOTTY: i32 = 25;

/// Everything is written first.
const DEFAULT: u32 = 0;
/// The changes made so far are, but not the data that waits.
const LOGFLUSH: u32 = 1;
const NOLOGFLUSH: u32 = 2;

const IMAGE: &str = "/shutdown.img";
const ROOT: &str = "/shutdown";
static DATA: [u8; 100_000] = [7; 100_000];

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn seteuid(user: u32) -> c_int;
}

fn shut_down(file: &File, flags: u32) -> io::Result<()> {
    // SAFETY: the request reads one `u32`.
    match unsafe { ioctl(file.as_raw_fd(), EXT4_IOC_SHUTDOWN, &flags) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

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

fn refused<T: Debug>(result: io::Result<T>, errno: i32, what: &str) {
    let error = result.map(drop).map_err(|err| err.raw_os_error());
    expect(error, Err(Some(errno)), what);
}

fn mount() -> File {
    run("mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    must(File::open(ROOT), "opening the filesystem")
}

/// Shuts the filesystem down with `flags` under files that are in use, and
/// returns whether the next mount has the file whose name nobody synced, and
/// whether that has its data.
fn after(flags: u32) -> (bool, bool) {
    let root = mount();
    must(fs::write(path("kept"), DATA), "writing");
    let kept = File::options().read(true).write(true).open(path("kept"));
    let kept = must(kept, "opening");
    must(kept.sync_all(), "fsync");
    must(root.sync_all(), "fsync of the directory");
    must(fs::write(path("new"), DATA), "writing");
    must(shut_down(&root, flags), "the shutdown");

    refused(kept.read_at(&mut [0; 8], 0), EIO, "a read");
    refused(kept.write_at(b"more", 0), EIO, "a write");
    refused(kept.sync_all(), EIO, "fsync");
    refused(kept.set_len(0), EIO, "truncating");
    refused(File::open(path("kept")), EIO, "opening a file");
    refused(File::create(path("more")), EIO, "creating a file");
    refused(fs::create_dir(path("more")), EIO, "making a directory");
    refused(fs::remove_file(path("kept")), EIO, "removing a file");
    refused(fs::rename(path("kept"), path("more")), EIO, "renaming");
    let size = must(fs::metadata(path("kept")), "stat").len();
    expect(size, DATA.len() as u64, "the size");
    let mounts = must(fs::read_to_string("/proc/mounts"), "/proc/mounts");
    let is_told = |line: &str| {
        let fields: Vec<&str> = line.split(' ').collect();
        fields[1] == ROOT && fields[3].split(',').any(|option| option == "shutdown")
    };
    expect(mounts.lines().any(is_told), true, "it is among the options");
    must(shut_down(&root, flags), "a second shutdown");
    drop((root, kept));
    run("umount", &[ROOT]);

    let root = mount();
    expect(
        must(fs::read(path("kept")), "reading") == DATA,
        true,
        "what was synced is there",
    );
    let new = fs::read(path("new"));
    let found = (new.is_ok(), new.is_ok_and(|data| data == DATA));
    if found.0 {
        must(fs::remove_file(path("new")), "removing");
    }
    drop(root);
    run("umount", &[ROOT]);
    run("e2fsck", &["-fn", IMAGE]);
    found
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(64 << 20), "the image's size");
    drop(image);
    run("mkfs.ext4", &["-q", "-F", IMAGE]);
    let root = mount();
    refused(shut_down(&root, 3), EINVAL, "an unknown kind");
    // SAFETY: the program has one thread, and takes its user back.
    unsafe { seteuid(1000) };
    let as_user = shut_down(&root, DEFAULT);
    // SAFETY: as above.
    unsafe { seteuid(0) };
    refused(as_user, EPERM, "a user");
    let proc = must(File::open("/proc"), "opening /proc");
    refused(shut_down(&proc, DEFAULT), ENOTTY, "proc");
    drop(root);
    run("umount", &[ROOT]);

    expect(after(DEFAULT), (true, true), "with everything written");
    expect(after(LOGFLUSH).0, true, "with the names written");
    // Unless a commit came by itself in between.
    let is_lost = (0..5).any(|_| after(NOLOGFLUSH) == (false, false));
    expect(is_lost, true, "with nothing written");
    must(fs::remove_file(IMAGE), "removing the image");
    must(fs::remove_dir(ROOT), "rmdir");
}
