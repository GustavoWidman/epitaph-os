//! Runs both programs on files.

use cairn::{Kind, Volume, ROOT};
use cairn_tools::Image;
use cpio::{Device, Entry, FileType, Writer};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    process::{Command, Output},
};

const MIB: u64 = 1 << 20;
const SIZE: u64 = 288 * MIB;

fn file(name: &str, size: u64) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_file(&path);
    File::create(&path).unwrap().set_len(size).unwrap();
    path
}

fn mkfs(args: &[&str], path: &Path) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mkfs-cairn"));
    command.args(args).arg(path).output().unwrap()
}

fn fsck(args: &[&str], path: &Path) -> (Option<i32>, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fsck-cairn"));
    let output = command.args(args).arg(path).output().unwrap();
    let text = [output.stdout, output.stderr].concat();
    (output.status.code(), String::from_utf8(text).unwrap())
}

fn entry<'a>(name: &'a str, file_type: FileType, data: &'a [u8]) -> Entry<'a> {
    Entry {
        name: name.as_bytes(),
        file_type,
        permissions: 0o640,
        ino: 0,
        uid: 5,
        gid: 6,
        nlink: 1,
        mtime: 77,
        dev: Device::default(),
        rdev: Device::default(),
        data,
    }
}

#[test]
fn an_archive_is_what_the_volume_has() {
    let path = file("archive.img", SIZE + 3 * MIB);
    let archive = path.with_extension("cpio");
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i / 7) as u8).collect();
    // Zeros, but for a few bytes that are not on a block.
    let mut sparse = vec![0; 5_000_000];
    sparse[2_000_100..][..9_000].fill(7);
    let mut writer = Writer::new(File::create(&archive).unwrap());
    let console = Device {
        major: 5,
        minor: 0x1234,
    };
    for entry in [
        entry("deep/down/big", FileType::Regular, &big),
        entry("sparse", FileType::Regular, &sparse),
        entry("deep/down", FileType::Directory, b""),
        Entry {
            mtime: 99,
            ..entry("deep/down/later", FileType::Regular, b"")
        },
        entry("./link", FileType::Symlink, b"deep/down"),
        Entry {
            rdev: console,
            ..entry("console", FileType::CharDevice, b"")
        },
        Entry {
            ino: 9,
            nlink: 2,
            ..entry("one", FileType::Regular, b"")
        },
        Entry {
            ino: 9,
            nlink: 2,
            ..entry("deep/two", FileType::Regular, b"shared")
        },
    ] {
        writer.append(&entry).unwrap();
    }
    writer.finish().unwrap();
    let offset = MIB.to_string();
    let size = SIZE.to_string();
    let place = ["-o", &offset, "-s", &size];
    let made = mkfs(
        &[
            &place[..],
            &["-L", "root", "-U", "00112233-4455-6677-8899-aabbccddeeff"],
            &["-d", archive.to_str().unwrap()],
        ]
        .concat(),
        &path,
    );
    assert!(made.status.success(), "{made:?}");
    let (status, text) = fsck(&place, &path);
    assert_eq!(status, Some(0), "{text}");
    assert!(text.ends_with(": clean\n"), "{text}");

    let image = Image::open(&path, MIB, Some(SIZE), false).unwrap();
    let mut volume = Volume::mount(image).unwrap();
    assert_eq!(volume.label(), b"root");
    assert_eq!(volume.uuid()[..3], [0, 0x11, 0x22]);
    let deep = volume.lookup(ROOT, b"deep").unwrap();
    assert_eq!(volume.inode(deep).unwrap().perm, 0o755);
    let down = volume.lookup(deep, b"down").unwrap();
    let inode = volume.inode(down).unwrap();
    assert_eq!((inode.perm, inode.uid, inode.gid), (0o640, 5, 6));
    // The file that came after it does not change that.
    assert_eq!((inode.mtime, inode.ctime), (77_000_000_000, 77_000_000_000));
    let later = volume.lookup(down, b"later").unwrap();
    assert_eq!(volume.inode(later).unwrap().mtime, 99_000_000_000);
    let id = volume.lookup(down, b"big").unwrap();
    let mut back = vec![0; big.len()];
    assert_eq!(volume.read(id, 0, &mut back), Ok(big.len()));
    assert!(back == big);
    let id = volume.lookup(ROOT, b"sparse").unwrap();
    let mut back = vec![1; sparse.len()];
    assert_eq!(volume.read(id, 0, &mut back), Ok(sparse.len()));
    assert!(back == sparse);
    let blocks = volume.blocks(id).unwrap();
    assert_eq!(blocks, 3);
    let link = volume.lookup(ROOT, b"link").unwrap();
    assert_eq!(volume.inode(link).unwrap().kind, Kind::Symlink);
    let console = volume.lookup(ROOT, b"console").unwrap();
    // As `makedev(5, 0x1234)` is.
    assert_eq!(volume.inode(console).unwrap().rdev, 0x0120_0534);
    let one = volume.lookup(ROOT, b"one").unwrap();
    assert_eq!(volume.lookup(deep, b"two"), Ok(one));
    let inode = volume.inode(one).unwrap();
    assert_eq!((inode.links, inode.size), (2, 6));
}

/// Names have other places in each volume, so that nobody can prepare some
/// that collide.
#[test]
fn volumes_hash_names_apart() {
    let place = |name: &str| {
        let path = file(name, SIZE);
        let uuid = "00112233-4455-6677-8899-aabbccddeeff";
        assert!(mkfs(&["-q", "-U", uuid], &path).status.success());
        let image = Image::open(&path, 0, None, true).unwrap();
        let mut volume = Volume::mount(image).unwrap();
        volume.file(ROOT, b"name", b"").unwrap();
        let entry = volume.list(ROOT, 0).unwrap().next().unwrap().unwrap();
        entry.position
    };
    assert_ne!(place("one.img"), place("other.img"));
}

#[test]
fn what_a_device_has_stays_without_force() {
    let path = file("used.img", SIZE);
    assert!(mkfs(&["-q"], &path).status.success());
    let before = mkfs(&["-q"], &path);
    assert_eq!(before.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&before.stderr).contains("-f"));
    assert!(mkfs(&["-f", "-q"], &path).status.success());
    assert_eq!(fsck(&["-q"], &path), (Some(0), String::new()));
}

#[test]
fn bad_arguments_and_small_devices_are_refused() {
    let path = file("small.img", 200 * MIB);
    let small = mkfs(&[], &path);
    assert_eq!(small.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&small.stderr).contains("too small"));
    assert_eq!(mkfs(&["-x"], &path).status.code(), Some(2));
    assert_eq!(mkfs(&["-U", "12"], &path).status.code(), Some(2));
    assert_eq!(fsck(&["-s"], &path).0, Some(16));
    assert_eq!(fsck(&[], &path).0, Some(4));
    assert_eq!(fsck(&[], Path::new("/nowhere")).0, Some(8));
}

/// A log that was not checkpointed is recovered, once.
#[test]
fn recovery_leaves_a_clean_volume() {
    let path = file("crashed.img", SIZE);
    assert!(mkfs(&["-q"], &path).status.success());
    let image = Image::open(&path, 0, None, true).unwrap();
    let mut volume = Volume::mount(image).unwrap();
    let id = volume.file(ROOT, b"kept", b"contents").unwrap();
    volume.fsync(id).unwrap();
    drop(volume);
    assert_eq!(fsck(&["-q"], &path).0, Some(0));
    assert_eq!(fsck(&["-r", "-q"], &path), (Some(1), String::new()));
    assert_eq!(fsck(&["-r", "-q"], &path), (Some(0), String::new()));
    let image = Image::open(&path, 0, None, false).unwrap();
    let volume = Volume::mount(image).unwrap();
    assert!(volume.lookup(ROOT, b"kept").is_ok());
}

/// A flipped bit is found.
#[test]
fn damage_is_reported() {
    let path = file("damaged.img", SIZE);
    assert!(mkfs(&["-q"], &path).status.success());
    let mut bytes = fs::read(&path).unwrap();
    bytes[100] ^= 4;
    bytes[4096 + 100] ^= 4;
    fs::write(&path, &bytes).unwrap();
    let (status, text) = fsck(&[], &path);
    assert_eq!(status, Some(4), "{text}");
}
