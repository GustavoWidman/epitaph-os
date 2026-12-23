//! The label and the UUID of a mounted filesystem, by the ioctls that
//! `e2label` and `tune2fs` use: programs find them on the device at once, in
//! the backups of the superblock too, and the next mount has them.

use std::ffi::{c_int, c_ulong};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};
use cases::namespaces;
use cases::raw::{EINVAL, EOPNOTSUPP, EPERM};

const FS_IOC_GETFSLABEL: c_ulong = 0x8100_9431;
const FS_IOC_SETFSLABEL: c_ulong = 0x4100_9432;
const EXT4_IOC_GETFSUUID: c_ulong = 0x8008_662c;
const EXT4_IOC_SETFSUUID: c_ulong = 0x4008_662c;
const FS_IOC_GETFSUUID: c_ulong = 0x8011_1500;
const ENOTTY: i32 = 25;
const EROFS: i32 = 30;

const IMAGE: &str = "/names.img";
const ROOT: &str = "/names";
const UUID: [u8; 16] = *b"0123456789abcdef";
const WRITTEN: &str = "30313233-3435-3637-3839-616263646566";

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn seteuid(user: u32) -> c_int;
}

/// Hands `data` to the request, which reads or writes no more than that.
fn ask<T>(file: &File, request: c_ulong, data: &mut T) -> Result<(), i32> {
    // SAFETY: each request here is made with as much as it takes.
    match unsafe { ioctl(file.as_raw_fd(), request, data) } {
        -1 => Err(io::Error::last_os_error().raw_os_error().unwrap_or(0)),
        _ => Ok(()),
    }
}

fn label(file: &File) -> Result<String, i32> {
    let mut label = [b'x'; 256];
    ask(file, FS_IOC_GETFSLABEL, &mut label)?;
    let end = label.iter().position(|&byte| byte == 0);
    let end = end.unwrap_or_else(|| fail("a label without an end"));
    Ok(String::from_utf8_lossy(&label[..end]).into_owned())
}

fn set_label(file: &File, new: &str) -> Result<(), i32> {
    let mut label = [0; 256];
    label[..new.len()].copy_from_slice(new.as_bytes());
    ask(file, FS_IOC_SETFSLABEL, &mut label)
}

/// `struct fsuuid`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
struct Uuid {
    len: u32,
    flags: u32,
    bytes: [u8; 16],
}

fn uuid(len: u32, flags: u32, bytes: [u8; 16]) -> Uuid {
    Uuid { len, flags, bytes }
}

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

/// Makes a filesystem with several groups and mounts it. Returns its device.
fn mount(features: &str) -> (String, File) {
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(64 << 20), "the image's size");
    drop(image);
    let args = ["-q", "-F", "-b", "1024", "-L", "old", "-O", features, IMAGE];
    run("mkfs.ext4", &args);
    let device = run("losetup", &["--find", "--show", IMAGE]);
    let root = mount_again(&device, "rw");
    (device, root)
}

fn mount_again(device: &str, options: &str) -> File {
    run("mount", &["-t", "ext4", "-o", options, device, ROOT]);
    must(File::open(ROOT), "open")
}

/// A line of the superblock and one of its backup in group 1.
fn on_disk(device: &str, line: &str) -> [String; 2] {
    let backup = [
        "-h",
        "-o",
        "superblock=8193",
        "-o",
        "blocksize=1024",
        device,
    ];
    [&["-h", device][..], &backup].map(|args| {
        let all = run("dumpe2fs", args);
        let line = all.lines().find_map(|found| found.strip_prefix(line));
        line.unwrap_or_else(|| fail(all.clone())).trim().to_string()
    })
}

fn labels() {
    let (device, root) = mount("metadata_csum");
    expect(label(&root), Ok("old".into()), "the label of mkfs");
    // The most there is room for.
    let long = "sixteen letters!";
    // SAFETY: a plain call.
    let as_user = |user| unsafe { seteuid(user) };
    as_user(1000);
    expect(set_label(&root, "new"), Err(EPERM), "a user's label");
    expect(label(&root), Ok("old".into()), "the label for a user");
    as_user(0);
    let too_long = set_label(&root, &format!("{long}!"));
    expect(too_long, Err(EINVAL), "a label of 17 bytes");
    for new in [long, "", "short"] {
        expect(set_label(&root, new), Ok(()), "a label");
        expect(label(&root), Ok(new.into()), "the label");
        let shown = if new.is_empty() { "<none>" } else { new };
        let found = on_disk(&device, "Filesystem volume name:");
        expect(found, [shown; 2].map(String::from), "the label on the disk");
        must(fs::write(format!("{ROOT}/file"), new), "write");
    }
    run("e2label", &[&device, "by e2label"]);
    expect(
        label(&root),
        Ok("by e2label".into()),
        "the label of e2label",
    );
    must(fs::write(format!("{ROOT}/file"), "more"), "write");
    drop(root);
    run("umount", &[ROOT]);
    run("e2fsck", &["-fn", &device]);
    let root = mount_again(&device, "ro");
    expect(label(&root), Ok("by e2label".into()), "after another mount");
    expect(set_label(&root, "new"), Err(EROFS), "on a read-only mount");
    drop(root);
    run("umount", &[ROOT]);
    run("losetup", &["-d", &device]);
}

fn uuids() {
    let (device, root) = mount("metadata_csum,^metadata_csum_seed");
    let mut new = uuid(16, 0, UUID);
    let refused = ask(&root, EXT4_IOC_SETFSUUID, &mut new);
    expect(refused, Err(EOPNOTSUPP), "a UUID that checksums start from");
    drop(root);
    run("umount", &[ROOT]);
    run("losetup", &["-d", &device]);

    let (device, root) = mount("metadata_csum,metadata_csum_seed");
    let mut old = uuid(0, 0, UUID);
    must_ask(&root, EXT4_IOC_GETFSUUID, &mut old);
    expect(old, uuid(16, 0, UUID), "the length of a UUID");
    must_ask(&root, EXT4_IOC_GETFSUUID, &mut old);
    let mut general = [0u8; 17];
    must_ask(&root, FS_IOC_GETFSUUID, &mut general);
    expect(general[0], 16, "the length of a UUID");
    expect(
        &general[1..],
        &old.bytes[..],
        "the UUID for all filesystems",
    );
    for (request, mut bad) in [
        (EXT4_IOC_GETFSUUID, uuid(15, 0, UUID)),
        (EXT4_IOC_GETFSUUID, uuid(16, 1, UUID)),
        (EXT4_IOC_SETFSUUID, uuid(0, 0, UUID)),
        (EXT4_IOC_SETFSUUID, uuid(17, 0, UUID)),
        (EXT4_IOC_SETFSUUID, uuid(16, 1, UUID)),
    ] {
        expect(ask(&root, request, &mut bad), Err(EINVAL), "a bad UUID");
    }
    must_ask(&root, EXT4_IOC_SETFSUUID, &mut new);
    let mut found = uuid(16, 0, [0; 16]);
    must_ask(&root, EXT4_IOC_GETFSUUID, &mut found);
    expect(found, new, "the new UUID");
    let on_disk = on_disk(&device, "Filesystem UUID:");
    expect(
        on_disk,
        [WRITTEN; 2].map(String::from),
        "the UUID on the disk",
    );
    must(fs::write(format!("{ROOT}/file"), "more"), "write");
    drop(root);
    run("umount", &[ROOT]);
    run("e2fsck", &["-fn", &device]);
    let root = mount_again(&device, "rw");
    must_ask(&root, FS_IOC_GETFSUUID, &mut general);
    expect(&general[1..], &UUID[..], "the UUID after another mount");
    drop(root);
    run("umount", &[ROOT]);
    run("losetup", &["-d", &device]);
}

fn must_ask<T>(file: &File, request: c_ulong, data: &mut T) {
    expect(ask(file, request, data), Ok(()), "a request for a UUID");
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    labels();
    uuids();
    must(namespaces::mount("none", ROOT, "tmpfs", 0), "tmpfs");
    let root = must(File::open(ROOT), "open");
    expect(label(&root), Err(ENOTTY), "the label of a tmpfs");
    expect(set_label(&root, "new"), Err(ENOTTY), "a label for a tmpfs");
    drop(root);
    must(namespaces::umount(ROOT, 0), "umount");
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "removing the image");
}
