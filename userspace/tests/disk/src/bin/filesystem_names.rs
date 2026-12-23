//! The label and the UUID of a mounted filesystem, by the ioctls that
//! `e2label` and `tune2fs` use: programs find them on the device at once, in
//! the backups of the superblock too, and the next mount has them.

use std::ffi::{c_int, c_ulong};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::{expect, must};
use cases::namespaces;
use cases::raw::{EBUSY, EINVAL, EOPNOTSUPP, EPERM, EROFS};
use cases::turns::is_epitaph;

const FS_IOC_GETFSLABEL: c_ulong = 0x8100_9431;
const FS_IOC_SETFSLABEL: c_ulong = 0x4100_9432;
const EXT4_IOC_GETFSUUID: c_ulong = 0x8008_662c;
const EXT4_IOC_SETFSUUID: c_ulong = 0x4008_662c;
const FS_IOC_GETFSUUID: c_ulong = 0x8011_1500;
const FIFREEZE: c_ulong = 0xc004_5877;
const FITHAW: c_ulong = 0xc004_5878;
const EXT4_IOC_SHUTDOWN: c_ulong = 0x8004_587d;
/// The disk gets nothing more, or the journal alone.
const NOLOGFLUSH: u32 = 2;
const LOGFLUSH: u32 = 1;
const ENOTTY: i32 = 25;
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
/// Where the superblock has the UUID, and where the label.
const UUID_AT: u64 = 1024 + 0x68;
const LABEL_AT: u64 = 1024 + 0x78;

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

/// What a superblock on the device has at `at`.
fn name_at(device: &File, at: u64) -> [u8; 16] {
    let mut name = [0; 16];
    must(device.read_exact_at(&mut name, at), "reading the device");
    name
}

/// Changes one name over and over, each time with a look at the device, until
/// the filesystem is shut down. Returns the number that went well last, and the
/// one that failed then.
fn rename_on(root: &File, device: &File, at: u64, over: &AtomicBool) -> [u32; 2] {
    let waits = is_epitaph();
    let mut last = 0;
    for round in 1.. {
        let new = name_of(round);
        let result = match at {
            LABEL_AT => set_label(root, &String::from_utf8_lossy(&new)),
            _ => ask(root, EXT4_IOC_SETFSUUID, &mut uuid(16, 0, new)),
        };
        match result {
            Ok(()) => {
                last = round;
                expect(name_at(device, at), new, "a name on the device");
            }
            Err(EROFS) if !over.load(Ordering::SeqCst) => {}
            // Linux lets one change them at a time.
            Err(EBUSY) if !waits => {}
            Err(_) if over.load(Ordering::SeqCst) => return [last, round],
            Err(errno) => fail(format!("a new name failed with error {errno}")),
        }
        // Others have the filesystem for a moment.
        thread::sleep(Duration::from_micros(500));
    }
    unreachable!()
}

fn name_of(round: u32) -> [u8; 16] {
    let mut name = [0; 16];
    name.copy_from_slice(format!("{round:016}").as_bytes());
    name
}

/// Both names change beside commits, freezes and read-only remounts, up to a
/// shutdown. A call that goes well has changed the device, and a frozen or
/// read-only filesystem changes nothing there.
fn beside_others() {
    let (path, root) = mount("metadata_csum,metadata_csum_seed");
    let device = must(File::open(&path), "the device");
    let over = AtomicBool::new(false);
    let names = || [LABEL_AT, UUID_AT].map(|at| name_at(&device, at));
    let stays = |what: &str| {
        let before = names();
        thread::sleep(Duration::from_millis(2));
        expect(names(), before, what);
    };
    let remount = |flags: u64| {
        // A change on its way keeps the filesystem writable.
        for _ in 0..10_000 {
            match namespaces::mount("none", ROOT, "ext4", MS_REMOUNT | flags) {
                Err(EBUSY) => thread::sleep(Duration::from_micros(200)),
                result => return must(result, "a remount"),
            };
        }
        fail("the filesystem stays busy")
    };
    let last = thread::scope(|scope| {
        let changers = [LABEL_AT, UUID_AT].map(|at| {
            let (root, device, over) = (&root, &device, &over);
            scope.spawn(move || rename_on(root, device, at, over))
        });
        scope.spawn(|| {
            for round in 0.. {
                if over.load(Ordering::SeqCst) {
                    break;
                }
                let dir = format!("{ROOT}/{}", round % 2);
                // The filesystem may be read-only.
                let _ = fs::create_dir(&dir).and_then(|()| fs::remove_dir(&dir));
                let _ = root.sync_all();
            }
        });
        for _ in 0..50 {
            must(ask(&root, FIFREEZE, &mut 0u64), "FIFREEZE");
            stays("names on a frozen filesystem");
            must(ask(&root, FITHAW, &mut 0u64), "FITHAW");
            thread::sleep(Duration::from_millis(2));
            remount(MS_RDONLY);
            stays("names on a read-only filesystem");
            remount(0);
            thread::sleep(Duration::from_millis(2));
        }
        over.store(true, Ordering::SeqCst);
        // Linux leaves a name that it has told of to the next commit.
        let mut how = if is_epitaph() { NOLOGFLUSH } else { LOGFLUSH };
        must(ask(&root, EXT4_IOC_SHUTDOWN, &mut how), "the shutdown");
        changers.map(|changer| changer.join().unwrap_or_else(|_| fail("a thread ended")))
    });
    println!("the last names that went well: {last:?}");
    expect(
        last.iter().all(|[last, _]| *last > 10),
        true,
        "enough names",
    );
    drop((root, device));
    run("umount", &[ROOT]);
    let root = mount_again(&path, "rw");
    let device = must(File::open(&path), "the device");
    for (at, last) in [LABEL_AT, UUID_AT].into_iter().zip(last) {
        let found = name_at(&device, at);
        // The one that failed may be there as well.
        let is_there = last.map(name_of).contains(&found);
        if is_epitaph() && !is_there {
            fail(format!("{found:?} after the shutdown, not one of {last:?}"));
        }
    }
    drop((root, device));
    run("umount", &[ROOT]);
    run("e2fsck", &["-fn", &path]);
    run("losetup", &["-d", &path]);
}

fn must_ask<T>(file: &File, request: c_ulong, data: &mut T) {
    expect(ask(file, request, data), Ok(()), "a request for a UUID");
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    labels();
    uuids();
    beside_others();
    must(namespaces::mount("none", ROOT, "tmpfs", 0), "tmpfs");
    let root = must(File::open(ROOT), "open");
    expect(label(&root), Err(ENOTTY), "the label of a tmpfs");
    expect(set_label(&root, "new"), Err(ENOTTY), "a label for a tmpfs");
    drop(root);
    must(namespaces::umount(ROOT, 0), "umount");
    must(fs::remove_dir(ROOT), "rmdir");
    must(fs::remove_file(IMAGE), "removing the image");
}
