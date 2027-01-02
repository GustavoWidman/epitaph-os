use crate::common;

use std::path::PathBuf;

use abi::{AtFlags, AT_FDCWD};
use common::*;
use cpio::{Device, Entry, FileType as CpioType, Writer};
use vfs::{unpack_initramfs, Dev, Errno, FileType, UnpackError};

fn unpack(world: &World, archive: &[u8]) -> Result<(), UnpackError> {
    unpack_initramfs(world.vfs.root().inode(), archive)
}

/// The archive `cargo xtask initramfs x86_64` writes.
fn built_initramfs() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../build/x86_64/initramfs.cpio");
    std::fs::read(&path).unwrap_or_else(|err| {
        panic!(
            "{}: {err}; run `cargo xtask initramfs x86_64` first",
            path.display()
        )
    })
}

#[test]
fn the_built_initramfs_runs_sh_through_busybox() {
    let world = World::new();
    unpack(&world, &built_initramfs()).unwrap();

    let sh = world.lookup("/bin/sh").unwrap();
    let busybox = world.lookup("/bin/busybox").unwrap();
    assert_eq!(sh.stat().ino, busybox.stat().ino);
    assert_eq!(sh.file_type(), FileType::Regular);
    assert_eq!(sh.stat().mode, 0o100755);

    let link = world
        .vfs
        .lookup(
            &world.caller(),
            AT_FDCWD,
            b"/bin/sh",
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .unwrap();
    assert_eq!(link.readlink().unwrap(), b"busybox");

    let fd = world.open("/bin/sh", RDONLY, 0).unwrap();
    let mut magic = [0; 4];
    world.file(fd).read(&mut magic).unwrap();
    assert_eq!(&magic, b"\x7fELF");
    assert_eq!(
        world.read_file("/bin/busybox").unwrap().len() as i64,
        busybox.stat().size
    );

    assert_eq!(world.stat("/tmp").unwrap().mode, 0o041777);
    assert_eq!(world.stat("/root").unwrap().mode, 0o040700);
    assert!(world.list("/bin").contains(&"ls".to_string()));
}

fn entry<'a>(name: &'a str, file_type: CpioType, permissions: u32, data: &'a [u8]) -> Entry<'a> {
    Entry {
        name: name.as_bytes(),
        file_type,
        permissions,
        ino: 0,
        uid: 0,
        gid: 0,
        nlink: 1,
        mtime: 0,
        dev: Device::default(),
        rdev: Device::default(),
        data,
    }
}

fn archive(entries: &[Entry]) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new());
    for (ino, entry) in entries.iter().enumerate() {
        let entry = Entry {
            ino: if entry.ino == 0 {
                ino as u32 + 1000
            } else {
                entry.ino
            },
            ..*entry
        };
        writer.append(&entry).unwrap();
    }
    writer.finish().unwrap()
}

#[test]
fn every_entry_kind_unpacks_with_its_attributes() {
    let world = World::new();
    let hard = |name, data| Entry {
        ino: 7,
        nlink: 3,
        ..entry(name, CpioType::Regular, 0o640, data)
    };
    let bytes = archive(&[
        Entry {
            mtime: 1_234,
            uid: 5,
            gid: 6,
            ..entry("./etc", CpioType::Directory, 0o750, b"")
        },
        Entry {
            mtime: 5_678,
            uid: 1000,
            gid: 100,
            ..entry("etc/motd", CpioType::Regular, 0o4644, b"hello")
        },
        entry("etc/link", CpioType::Symlink, 0o777, b"motd"),
        hard("etc/h1", b""),
        hard("etc/h2", b""),
        hard("etc/h3", b"shared data"),
        Entry {
            rdev: Device { major: 1, minor: 3 },
            ..entry("etc/null", CpioType::CharDevice, 0o666, b"")
        },
        Entry {
            rdev: Device { major: 8, minor: 1 },
            ..entry("etc/disk", CpioType::BlockDevice, 0o660, b"")
        },
        entry("etc/fifo", CpioType::Fifo, 0o600, b""),
        entry("etc/sock", CpioType::Socket, 0o755, b""),
    ]);
    unpack(&world, &bytes).unwrap();

    let etc = world.stat("/etc").unwrap();
    assert_eq!((etc.mode, etc.uid, etc.gid), (0o040750, 5, 6));
    assert_eq!(etc.mtime.tv_sec, 1_234, "set after the directory filled");

    let motd = world.stat("/etc/motd").unwrap();
    assert_eq!((motd.mode, motd.uid, motd.gid), (0o104644, 1000, 100));
    assert_eq!(motd.mtime.tv_sec, 5_678);
    assert_eq!(world.read_file("/etc/motd").unwrap(), b"hello");
    assert_eq!(world.read_file("/etc/link").unwrap(), b"hello");

    let h1 = world.stat("/etc/h1").unwrap();
    assert_eq!(h1.nlink, 3);
    assert_eq!(world.stat("/etc/h3").unwrap().ino, h1.ino);
    assert_eq!(world.read_file("/etc/h1").unwrap(), b"shared data");

    let null = world.stat("/etc/null").unwrap();
    assert_eq!((null.mode, null.rdev), (0o020666, Dev::new(1, 3).encode()));
    assert_eq!(
        world.stat("/etc/disk").unwrap().rdev,
        Dev::new(8, 1).encode()
    );
    assert_eq!(world.stat("/etc/fifo").unwrap().mode, 0o010600);
    assert_eq!(world.stat("/etc/sock").unwrap().mode, 0o140755);
    let fd = world.open("/etc/null", RDWR, 0).unwrap();
    assert_eq!(world.file(fd).write(b"gone"), Ok(4));
}

#[test]
fn later_entries_replace_earlier_ones() {
    let world = World::new();
    let bytes = archive(&[
        entry("d", CpioType::Directory, 0o755, b""),
        entry("d/keep", CpioType::Regular, 0o644, b"kept"),
        entry("d", CpioType::Directory, 0o700, b""),
        entry("f", CpioType::Regular, 0o644, b"first"),
        entry("f", CpioType::Symlink, 0o777, b"d/keep"),
    ]);
    unpack(&world, &bytes).unwrap();
    assert_eq!(world.stat("/d").unwrap().mode, 0o040700);
    assert_eq!(world.read_file("/d/keep").unwrap(), b"kept");
    assert_eq!(world.read_file("/f").unwrap(), b"kept");
}

#[test]
fn bad_archives_and_names_fail() {
    let world = World::new();
    let truncated = &archive(&[entry("f", CpioType::Regular, 0o644, b"data")])[..120];
    assert!(matches!(
        unpack(&world, truncated),
        Err(UnpackError::Archive(_))
    ));
    let escape = archive(&[entry("../f", CpioType::Regular, 0o644, b"")]);
    assert_eq!(
        unpack(&world, &escape),
        Err(UnpackError::Entry {
            name: b"../f".to_vec(),
            errno: Errno::EINVAL
        })
    );
    let orphan = archive(&[entry("missing/f", CpioType::Regular, 0o644, b"")]);
    assert!(matches!(
        unpack(&world, &orphan),
        Err(UnpackError::Entry {
            errno: Errno::ENOENT,
            ..
        })
    ));
}

/// As NixOS has it, with the microcode in front and no directories for it.
#[test]
fn archives_behind_one_another_unpack() {
    let world = World::new();
    let hard = |name, data| Entry {
        ino: 7,
        nlink: 2,
        ..entry(name, CpioType::Regular, 0o644, data)
    };
    let microcode = "kernel/x86/microcode/AuthenticAMD.bin";
    let mut bytes = archive(&[
        entry(microcode, CpioType::Regular, 0o644, b"updates"),
        hard("first", b"first"),
    ]);
    bytes.resize(bytes.len().next_multiple_of(512), 0);
    bytes.extend(archive(&[hard("second", b"second")]));
    unpack(&world, &bytes).unwrap();
    assert_eq!(world.read_file("/first").unwrap(), b"first");
    assert_eq!(world.read_file("/second").unwrap(), b"second");
    assert!(!world.list("/").contains(&"kernel".to_string()));
}

#[test]
fn rubbish_between_archives_fails() {
    let world = World::new();
    let one = |name| archive(&[entry(name, CpioType::Regular, 0o644, b"data")]);
    let first = one("first");
    let bytes = [&first[..], &[0; 8], b"rubbish!", &one("second")].concat();
    let Err(UnpackError::Archive(err)) = unpack(&world, &bytes) else {
        panic!("rubbish was unpacked");
    };
    assert_eq!(err.offset, first.len() + 8);
    assert_eq!(world.read_file("/first").unwrap(), b"data");
    assert!(world.lookup("/second").is_err());
}
