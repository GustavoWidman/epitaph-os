//! The mount options `sync` and `dirsync`, of `mount(2)` and of `fsconfig`, at
//! the mount and at remounts: `/proc` shows them, and each call that changes a
//! file or a name there has its disk written, and flushed but on FAT.

use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};
use cases::mount_fds::{close, command, set, RECONFIGURE};
use cases::namespaces::umount;
use cases::raw::{at, call, text, Sys, CWD, EINVAL};
use disk::changes::Changes;
use disk::device;

const MS_SYNCHRONOUS: u64 = 16;
const MS_REMOUNT: u64 = 32;
const MS_DIRSYNC: u64 = 128;
const MS_RELATIME: u64 = 1 << 21;

const IMAGE: &str = "/synchronous-mounts.img";
const ROOT: &str = "/synchronous-mounts";
const OVER: &str = "/synchronous-mounts-over";

/// What a tool prints.
fn run(tool: &str, args: &[&str]) -> String {
    let output = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .output();
    let output = must(output, tool);
    if !output.status.success() {
        fail(format!("{tool} {args:?} failed: {output:?}"));
    }
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn mount(source: &str, root: &str, kind: &str, flags: u64, data: &str) {
    let (source, target) = (text(source), text(root));
    let (kind, data) = (text(kind), text(data));
    let args = [at(&source), at(&target), at(&kind), flags, at(&data)];
    must(call(Sys::mount, args), root);
}

fn remount(root: &str, flags: u64) {
    mount("none", root, "none", MS_REMOUNT | MS_RELATIME | flags, "");
}

/// Changes the filesystem at `root` with the flag `option` of `fsconfig`.
fn reconfigure(root: &str, option: &str) -> Result<u64, i32> {
    let path = text(root);
    let fd = must(call(Sys::fspick, [CWD, at(&path), 0]), "fspick");
    must(set(fd, option, None), option);
    let changed = command(fd, RECONFIGURE);
    close(fd);
    changed
}

/// Which of the two options the filesystem at `root` has, as `/proc` says.
#[track_caller]
fn shown(root: &str, want: &[&str], what: &str) {
    let ours = |options: &str| -> Vec<String> {
        let options = options.split(',');
        let ours = options.filter(|option| ["sync", "dirsync"].contains(option));
        ours.map(str::to_string).collect()
    };
    let mounts = must(fs::read_to_string("/proc/self/mounts"), "mounts");
    let mut mounts = mounts.lines().map(|line| line.split(' ').collect());
    let line: Vec<&str> = mounts.rfind(|line: &Vec<&str>| line[1] == root).unwrap();
    expect(ours(line[3]), ours(&want.join(",")), what);
    let mounts = must(fs::read_to_string("/proc/self/mountinfo"), "mountinfo");
    let mut mounts = mounts.lines().map(|line| line.split(' ').collect());
    let line: Vec<&str> = mounts.rfind(|line: &Vec<&str>| line[4] == root).unwrap();
    expect(ours(line.last().unwrap()), ours(&want.join(",")), what);
    expect(ours(line[5]).len(), 0, "the options of the mount itself");
}

/// Which changes in a filesystem wait for the disk.
#[derive(Clone, Copy, PartialEq)]
enum Waits {
    None,
    Names,
    All,
}

/// Changes names and files in `dir` of the filesystem on `disk`.
fn change(what: &str, dir: &str, disk: (u64, u64), waits: Waits) {
    let (dir, other) = (format!("{dir}/dir"), format!("{dir}/other"));
    must(fs::create_dir(&dir), "mkdir");
    must(fs::create_dir(&other), "mkdir");
    let mut names = Changes::of(disk);
    names.names(&dir);
    names.links(&dir, &other);
    match waits {
        Waits::None => names.flushed_little(what),
        _ => names.each_flushed(what),
    }
    let file = format!("{dir}/file");
    must(File::create(&file), "create");
    let mut data = Changes::of(disk);
    data.data(&file);
    data.shape(&file);
    match waits {
        Waits::All => data.each_flushed(what),
        _ => data.flushed_little(what),
    }
    must(fs::remove_dir_all(dir), "remove");
    must(fs::remove_dir_all(other), "remove");
}

/// The filesystem that everything runs from.
fn root() {
    must(fs::create_dir_all(ROOT), "mkdir");
    let disk = device::whole(device::of("/"));
    remount("/", MS_SYNCHRONOUS);
    shown("/", &["sync"], "the root");
    change("the root with sync", ROOT, disk, Waits::All);
    remount("/", 0);
    shown("/", &[], "the root without it again");
    change("the root", ROOT, disk, Waits::None);
}

fn ext4() {
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(64 << 20), "the image's size");
    drop(image);
    run("mkfs.ext4", &["-q", "-F", IMAGE]);
    let device = run("losetup", &["--find", "--show", IMAGE]);
    mount(&device, ROOT, "ext4", MS_SYNCHRONOUS, "");
    let disk = device::of(ROOT);
    shown(ROOT, &["sync"], "ext4 with sync");
    change("ext4 with sync", ROOT, disk, Waits::All);

    for name in ["lower", "upper", "work"] {
        must(fs::create_dir(format!("{ROOT}/{name}")), "mkdir");
    }
    must(fs::create_dir(OVER), "mkdir");
    let layers = format!("lowerdir={ROOT}/lower,upperdir={ROOT}/upper,workdir={ROOT}/work");
    mount("none", OVER, "overlay", 0, &layers);
    change("an overlay on ext4 with sync", OVER, disk, Waits::All);
    must(umount(OVER, 0), "umount");

    must(reconfigure(ROOT, "async"), "a remount for async");
    shown(ROOT, &[], "ext4 with async");
    change("ext4 with async", ROOT, disk, Waits::None);
    // Only the first mount says whether names are synchronous.
    remount(ROOT, MS_DIRSYNC);
    let refused = reconfigure(ROOT, "dirsync");
    expect(refused, Err(EINVAL), "a remount for dirsync");
    shown(ROOT, &[], "ext4 after both");
    must(umount(ROOT, 0), "umount");

    mount(&device, ROOT, "ext4", MS_DIRSYNC, "");
    shown(ROOT, &["dirsync"], "ext4 with dirsync");
    change("ext4 with dirsync", ROOT, disk, Waits::Names);
    must(reconfigure(ROOT, "sync"), "a remount for sync");
    shown(ROOT, &["sync", "dirsync"], "ext4 with both");
    // A second mount of a filesystem has the options of the first.
    mount(&device, OVER, "ext4", 0, "");
    shown(OVER, &["sync", "dirsync"], "a second mount");
    must(umount(OVER, 0), "umount");
    remount(ROOT, 0);
    shown(ROOT, &["dirsync"], "ext4 with a remount for neither");
    must(umount(ROOT, 0), "umount");

    mount(&device, ROOT, "ext4", 0, "");
    shown(ROOT, &[], "ext4 mounted with neither");
    must(umount(ROOT, 0), "umount");
    must(fs::remove_dir(OVER), "rmdir");
    run("losetup", &["-d", &device]);
    run("e2fsck", &["-fn", IMAGE]);
}

fn fat() {
    // Where findfs looks for the disks.
    if !Path::new("/sys/block").exists() {
        mount("none", "/sys", "sysfs", 0, "");
    }
    let volume = run("findfs", &["LABEL=TESTESP"]);
    let mut volume = must(File::open(volume), "the volume");
    let mut image = must(File::create(IMAGE), "the image");
    must(io::copy(&mut volume, &mut image), "a copy of the volume");
    drop(image);
    let device = run("losetup", &["--find", "--show", IMAGE]);
    mount(&device, ROOT, "vfat", MS_SYNCHRONOUS, "");
    shown(ROOT, &["sync"], "FAT with sync");
    let dir = format!("{ROOT}/dir");
    must(fs::create_dir(&dir), "mkdir");
    let mut changes = Changes::of(device::of(ROOT));
    changes.names(&dir);
    changes.each_written("names on FAT with sync");
    let file = format!("{dir}/file");
    must(File::create(&file), "create");
    let mut changes = Changes::of(device::of(ROOT));
    changes.data(&file);
    changes.each_written("data on FAT with sync");
    must(umount(ROOT, 0), "umount");
    run("losetup", &["-d", &device]);
}

fn main() {
    root();
    if !disk::is_on_cairn() {
        ext4();
        fat();
        must(fs::remove_file(IMAGE), "removing the image");
    }
    must(fs::remove_dir(ROOT), "rmdir");
}
