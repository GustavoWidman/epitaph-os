//! `EXT4_IOC_CHECKPOINT` on a filesystem in a loop device: it empties the
//! journal's log and erases it if asked to, and what the log takes after that
//! outlives a power cut.

use std::ffi::{c_int, c_ulong};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::process::Command;
use std::ptr;

use cases::fail;
use cases::identity::{expect, must};
use cases::namespaces;
use cases::raw::{EINVAL, EPERM};

const EXT4_IOC_CHECKPOINT: c_ulong = 0x4004_662b;
const DISCARD: u32 = 1;
const ZEROOUT: u32 = 2;
const DRY_RUN: u32 = 4;

const EXT4_IOC_SHUTDOWN: c_ulong = 0x8004_587d;
const NOLOGFLUSH: u32 = 2;

const EFAULT: i32 = 14;
const ENODEV: i32 = 19;
const ENOTTY: i32 = 25;

const IMAGE: &str = "/checkpoint.img";
const ROOT: &str = "/checkpoint";

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn seteuid(user: u32) -> c_int;
    fn syncfs(fd: c_int) -> c_int;
}

fn ask(file: &File, request: c_ulong, flags: *const u32) -> Result<(), i32> {
    // SAFETY: both requests read one `u32`.
    match unsafe { ioctl(file.as_raw_fd(), request, flags) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error().raw_os_error().unwrap_or(0)),
    }
}

fn checkpoint(file: &File, flags: u32) -> Result<(), i32> {
    ask(file, EXT4_IOC_CHECKPOINT, &flags)
}

/// What a tool prints.
fn run(tool: &str, args: &[&str]) -> Vec<u8> {
    let output = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .output();
    let output = must(output, tool);
    if !output.status.success() {
        fail(format!("{tool} {args:?} failed: {output:?}"));
    }
    output.stdout
}

fn mkfs(features: &str) -> String {
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(32 << 20), "the image's size");
    drop(image);
    run(
        "mkfs.ext4",
        &["-q", "-F", "-b", "4096", "-O", features, IMAGE],
    );
    let device = run("losetup", &["--find", "--show", IMAGE]);
    String::from_utf8_lossy(&device).trim().to_string()
}

fn mount(device: &str, options: &str) -> File {
    run("mount", &["-t", "ext4", "-o", options, device, ROOT]);
    must(File::open(ROOT), "open")
}

fn unmount(root: File) {
    drop(root);
    run("umount", &[ROOT]);
}

/// Makes a file and has the log take it.
fn add(root: &File, name: &str) {
    must(fs::write(format!("{ROOT}/{name}"), name), "write");
    // SAFETY: a plain call.
    expect(unsafe { syncfs(root.as_raw_fd()) }, 0, "syncfs");
}

/// Whether the journal on `device` says that its log is empty, and whether
/// there are only zeros in it.
fn log(device: &str) -> (bool, bool) {
    let journal = run("debugfs", &["-R", "cat <8>", device]);
    let (superblock, log) = journal.split_at(4096);
    let start = &superblock[0x1c..0x20];
    (start == [0; 4], log.iter().all(|&byte| byte == 0))
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    let device = mkfs("has_journal");
    let root = mount(&device, "rw");
    add(&root, "first");
    expect(log(&device), (false, false), "a log in use");
    for flags in [8, DISCARD | ZEROOUT, DISCARD | ZEROOUT | DRY_RUN] {
        expect(checkpoint(&root, flags), Err(EINVAL), "bad flags");
    }
    let nowhere = ask(&root, EXT4_IOC_CHECKPOINT, ptr::null());
    expect(nowhere, Err(EFAULT), "flags nowhere");
    // SAFETY: a plain call.
    let as_user = |user| unsafe { seteuid(user) };
    as_user(1000);
    expect(
        checkpoint(&root, DRY_RUN),
        Err(EPERM),
        "a user's checkpoint",
    );
    as_user(0);
    for flags in [DRY_RUN, DRY_RUN | DISCARD, DRY_RUN | ZEROOUT] {
        expect(checkpoint(&root, flags), Ok(()), "a dry run");
    }
    expect(log(&device), (false, false), "the log after dry runs");

    expect(checkpoint(&root, 0), Ok(()), "a checkpoint");
    expect(log(&device), (true, false), "an empty log");
    for (flags, name) in [(ZEROOUT, "zeroed"), (DISCARD, "discarded")] {
        add(&root, name);
        expect(log(&device), (false, false), "a log in use again");
        expect(checkpoint(&root, flags), Ok(()), name);
        expect(log(&device), (true, true), name);
    }
    // Once more, with nothing in it.
    expect(checkpoint(&root, ZEROOUT), Ok(()), "an empty log zeroed");

    add(&root, "last");
    let down = ask(&root, EXT4_IOC_SHUTDOWN, &NOLOGFLUSH);
    expect(down, Ok(()), "the shutdown");
    unmount(root);
    let root = mount(&device, "rw");
    for name in ["first", "zeroed", "discarded", "last"] {
        let read = must(fs::read(format!("{ROOT}/{name}")), name);
        expect(&read[..], name.as_bytes(), "a file after the shutdown");
    }
    unmount(root);
    run("e2fsck", &["-fn", &device]);
    run("losetup", &["-d", &device]);

    let device = mkfs("^has_journal");
    let root = mount(&device, "rw");
    expect(checkpoint(&root, DRY_RUN), Err(ENODEV), "without a journal");
    unmount(root);
    run("losetup", &["-d", &device]);

    must(namespaces::mount("none", ROOT, "tmpfs", 0), "tmpfs");
    let root = must(File::open(ROOT), "open");
    expect(checkpoint(&root, 0), Err(ENOTTY), "a checkpoint of a tmpfs");
    drop(root);
    must(namespaces::umount(ROOT, 0), "umount");
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "removing the image");
}
