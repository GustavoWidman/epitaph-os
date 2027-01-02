use crate::common;

use std::collections::BTreeSet;
use std::sync::{atomic::Ordering, Arc};

use abi::{FallocFlags, OpenFlags, Timespec, AT_FDCWD};
use common::*;
use vfs::{
    copy_pieces, tmpfs::Tmpfs, AclKind, Dev, Errno, Host, MountFlags, PollEvents, TimeSet, Vfs,
    Whence, WriteAt, PAGE_SIZE,
};

#[test]
fn holes_read_as_zeros() {
    let world = World::new();
    let fd = world.open("/sparse", CREAT | RDWR, 0o644).unwrap();
    let file = world.file(fd);
    let far = 1 << 20;
    assert_eq!(file.pwrite(b"end", far), Ok(3));
    let stat = file.path().unwrap().stat();
    assert_eq!(stat.size, far + 3);
    assert_eq!(stat.blocks, 8, "only the written page is allocated");
    let mut buf = vec![0xff; 8192];
    assert_eq!(file.pread(&mut buf, 4096), Ok(8192));
    assert!(buf.iter().all(|&byte| byte == 0));
    let mut tail = [0xff; 16];
    assert_eq!(file.pread(&mut tail, far - 2), Ok(5));
    assert_eq!(&tail[..5], b"\0\0end");
    assert_eq!(file.pread(&mut tail, far + 3), Ok(0));
}

#[test]
fn truncation_drops_and_zeroes_data() {
    let world = World::new();
    world.write_file("/f", &vec![b'x'; PAGE_SIZE * 2 + 100]);
    let fd = world.open("/f", RDWR, 0).unwrap();
    let file = world.file(fd);
    file.truncate(5).unwrap();
    assert_eq!(file.path().unwrap().stat().blocks, 8);
    file.truncate(PAGE_SIZE as i64 + 10).unwrap();
    let mut buf = vec![0xff; PAGE_SIZE + 10];
    assert_eq!(file.pread(&mut buf, 0), Ok(PAGE_SIZE + 10));
    assert_eq!(&buf[..5], b"xxxxx");
    assert!(buf[5..].iter().all(|&byte| byte == 0));
    assert_eq!(file.truncate(-1), Err(Errno::EINVAL));

    let read_only = world.file(world.open("/f", RDONLY, 0).unwrap());
    assert_eq!(read_only.truncate(0), Err(Errno::EINVAL));
    let by_name = world.lookup("/f").unwrap();
    by_name.truncate(&world.cred, 0).unwrap();
    assert_eq!(by_name.stat().size, 0);
    assert_eq!(
        world.lookup("/").unwrap().truncate(&world.cred, 0),
        Err(Errno::EISDIR)
    );
}

#[test]
fn o_trunc_empties_an_existing_file() {
    let world = World::new();
    world.write_file("/f", b"contents");
    let fd = world.open("/f", WRONLY | OpenFlags::O_TRUNC, 0).unwrap();
    world.files.close(fd).unwrap();
    assert_eq!(world.read_file("/f").unwrap(), b"");
}

#[test]
fn o_append_writes_at_the_end() {
    let world = World::new();
    world.write_file("/log", b"start;");
    let append = WRONLY | OpenFlags::O_APPEND;
    let first = world.file(world.open("/log", append, 0).unwrap());
    let second = world.file(world.open("/log", append, 0).unwrap());
    first.write(b"one;").unwrap();
    second.write(b"two;").unwrap();
    first.seek(0, Whence::Set).unwrap();
    first.write(b"three;").unwrap();
    assert_eq!(first.seek(0, Whence::Cur), Ok(20));
    second.pwrite(b"four;", 0).unwrap();
    assert_eq!(
        world.read_file("/log").unwrap(),
        b"start;one;two;three;four;"
    );

    let plain = world.file(world.open("/log", WRONLY, 0).unwrap());
    plain.write(b"START").unwrap();
    assert_eq!(
        world.read_file("/log").unwrap(),
        b"START;one;two;three;four;"
    );
}

#[test]
fn reads_and_writes_share_the_offset() {
    let world = World::new();
    let file = world.file(world.open("/f", CREAT | RDWR, 0o644).unwrap());
    file.write(b"hello world").unwrap();
    assert_eq!(file.seek(-5, Whence::End), Ok(6));
    let mut buf = [0; 5];
    assert_eq!(file.read(&mut buf), Ok(5));
    assert_eq!(&buf, b"world");
    assert_eq!(file.read(&mut buf), Ok(0));
    assert_eq!(file.seek(-100, Whence::Cur), Err(Errno::EINVAL));
    assert_eq!(file.seek(3, Whence::Data), Ok(3));
    assert_eq!(file.seek(3, Whence::Hole), Ok(11));
    assert_eq!(file.seek(11, Whence::Data), Err(Errno::ENXIO));
    assert_eq!(Whence::from_raw(5), Err(Errno::EINVAL));
}

#[test]
fn access_modes_gate_reads_and_writes() {
    let world = World::new();
    world.write_file("/f", b"data");
    let read_only = world.file(world.open("/f", RDONLY, 0).unwrap());
    let write_only = world.file(world.open("/f", WRONLY, 0).unwrap());
    assert_eq!(read_only.write(b"x"), Err(Errno::EBADF));
    assert_eq!(write_only.read(&mut [0; 4]), Err(Errno::EBADF));
    assert_eq!(read_only.pwrite(b"x", 0), Err(Errno::EBADF));
    assert_eq!(read_only.pread(&mut [0; 4], -1), Err(Errno::EINVAL));
}

#[test]
fn f_setfl_changes_only_status_flags() {
    let world = World::new();
    world.write_file("/f", b"");
    let file = world.file(world.open("/f", WRONLY | OpenFlags::O_CLOEXEC, 0).unwrap());
    assert_eq!(file.flags(), WRONLY);
    file.set_status_flags(
        OpenFlags::O_APPEND | OpenFlags::O_NONBLOCK | OpenFlags::O_RDWR | OpenFlags::O_TRUNC,
    );
    assert_eq!(
        file.flags(),
        WRONLY | OpenFlags::O_APPEND | OpenFlags::O_NONBLOCK
    );
    assert!(file.nonblocking());
    file.set_status_flags(OpenFlags::empty());
    assert_eq!(file.flags(), WRONLY);
}

#[test]
fn getdents_lists_dot_dotdot_and_entries() {
    let world = World::new();
    world.mkdir("/d").unwrap();
    world.mkdir("/d/sub").unwrap();
    world.write_file("/d/file", b"");
    world.symlink("file", "/d/link").unwrap();
    let file = world.file(
        world
            .open("/d", RDONLY | OpenFlags::O_DIRECTORY, 0)
            .unwrap(),
    );
    let records = getdents(&file, 4096).unwrap();
    let summary: Vec<_> = records
        .iter()
        .map(|record| (record.name.as_str(), record.file_type, record.ino))
        .collect();
    assert_eq!(
        summary,
        [
            (".", 4, world.stat("/d").unwrap().ino),
            ("..", 4, world.stat("/").unwrap().ino),
            ("sub", 4, world.stat("/d/sub").unwrap().ino),
            ("file", 8, world.stat("/d/file").unwrap().ino),
            ("link", 10, world.lstat("/d/link").unwrap().ino),
        ]
    );
    assert_eq!(getdents(&file, 4096).unwrap(), []);
    // Seeking back to a reported offset resumes after that record.
    file.seek(records[2].off, Whence::Set).unwrap();
    let rest: Vec<_> = getdents(&file, 4096)
        .unwrap()
        .into_iter()
        .map(|record| record.name)
        .collect();
    assert_eq!(rest, ["file", "link"]);
    file.seek(0, Whence::Set).unwrap();
    assert_eq!(getdents(&file, 8).err(), Some(Errno::EINVAL));
    let regular = world.file(world.open("/d/file", RDONLY, 0).unwrap());
    assert_eq!(regular.getdents64(&mut [0; 64]), Err(Errno::ENOTDIR));
}

#[test]
fn a_mount_root_lists_itself_as_dotdot() {
    let world = World::new();
    world.mkdir("/mnt").unwrap();
    let at = world.lookup("/mnt").unwrap();
    world
        .mounts
        .mount(&at, world.tmpfs(2), MountFlags::default())
        .unwrap();
    let file = world.file(world.open("/mnt", RDONLY, 0).unwrap());
    let records = getdents(&file, 4096).unwrap();
    assert_eq!(records[0].ino, records[1].ino);
}

#[test]
fn a_listing_resumes_while_entries_come_and_go() {
    let world = World::new();
    world.mkdir("/d").unwrap();
    for i in 0..10 {
        world.write_file(&format!("/d/f{i}"), b"");
    }
    let file = world.file(world.open("/d", RDONLY, 0).unwrap());
    // Room for `.`, `..`, and three entries of 24 bytes each.
    let mut seen: Vec<String> = getdents(&file, 120)
        .unwrap()
        .into_iter()
        .map(|record| record.name)
        .collect();
    assert_eq!(seen, [".", "..", "f0", "f1", "f2"]);

    world.unlink("/d/f1").unwrap();
    world.unlink("/d/f7").unwrap();
    world.write_file("/d/new", b"");
    world.rename("/d/f8", "/d/f8-renamed", 0).unwrap();

    loop {
        let records = getdents(&file, 120).unwrap();
        if records.is_empty() {
            break;
        }
        seen.extend(records.into_iter().map(|record| record.name));
    }
    let unique: BTreeSet<_> = seen.iter().cloned().collect();
    assert_eq!(unique.len(), seen.len(), "no entry repeats: {seen:?}");
    for kept in ["f0", "f2", "f3", "f4", "f5", "f6", "f9"] {
        assert!(unique.contains(kept), "{kept} is listed: {seen:?}");
    }
    assert!(!unique.contains("f7"), "a removed unread entry is gone");
    assert!(
        unique.contains("new"),
        "an entry added before the end shows"
    );
}

#[test]
fn timestamps_follow_linux() {
    let world = World::new();
    world.mkdir("/d").unwrap();
    let at = world.lookup("/d").unwrap();
    world
        .mounts
        .mount(&at, world.tmpfs(2), MountFlags::RELATIME)
        .unwrap();
    let t0 = world.stat("/d").unwrap();
    world.clock.advance(10);
    world.write_file("/d/f", b"");
    let dir = world.stat("/d").unwrap();
    let file = world.stat("/d/f").unwrap();
    let now = |stat: &abi::Stat| (stat.atime.tv_sec, stat.mtime.tv_sec, stat.ctime.tv_sec);
    assert_eq!(dir.mtime.tv_sec, t0.mtime.tv_sec + 10);
    assert_eq!(dir.atime, t0.atime);
    let created = file.mtime.tv_sec;
    assert_eq!(now(&file), (created, created, created));

    world.clock.advance(10);
    let fd = world.open("/d/f", RDWR, 0).unwrap();
    world.file(fd).write(b"data").unwrap();
    let written = world.stat("/d/f").unwrap();
    assert_eq!(now(&written), (created, created + 10, created + 10));

    // relatime: a read after a write updates atime, a second read does not.
    let read = || {
        let file = world.file(fd);
        file.accessed(file.pread(&mut [0; 4], 0).unwrap());
    };
    world.clock.advance(10);
    read();
    assert_eq!(world.stat("/d/f").unwrap().atime.tv_sec, created + 20);
    world.clock.advance(10);
    read();
    assert_eq!(world.stat("/d/f").unwrap().atime.tv_sec, created + 20);

    world.clock.advance(10);
    world
        .lookup("/d/f")
        .unwrap()
        .chmod(&world.cred, 0o600)
        .unwrap();
    let changed = world.stat("/d/f").unwrap();
    assert_eq!(now(&changed), (created + 20, created + 10, created + 40));

    world.clock.advance(10);
    world.link("/d/f", "/d/g").unwrap();
    assert_eq!(world.stat("/d/f").unwrap().ctime.tv_sec, created + 50);
    assert_eq!(world.stat("/d").unwrap().mtime.tv_sec, created + 50);
}

/// Whatever moves `mtime` or `ctime`, or sets `atime`, has the next read move
/// `atime` under `relatime`, and only that one.
#[test]
fn a_read_after_any_change_moves_the_access_time() {
    type Change<'a> = dyn Fn() -> Result<(), Errno> + 'a;
    let world = World::new();
    world.mkdir("/d").unwrap();
    let at = world.lookup("/d").unwrap();
    world
        .mounts
        .mount(&at, world.tmpfs(2), MountFlags::RELATIME)
        .unwrap();
    world.write_file("/d/f", &vec![b'x'; PAGE_SIZE * 2]);
    let fd = world.open("/d/f", RDWR, 0).unwrap();
    let file = world.file(fd);
    let path = world.lookup("/d/f").unwrap();
    let top = world.lookup("/d").unwrap();
    let rule = |flags| world.mounts.set_flags(&top, false, None, |_| flags);
    let node = path.inode();
    let moves = || {
        world.clock.advance(10);
        let before = path.stat().atime;
        file.accessed(file.pread(&mut [0; 4], 0).unwrap());
        path.stat().atime != before
    };
    let punch = FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
    let page = PAGE_SIZE as i64;
    let changes: &[(&str, &Change<'_>)] = &[
        ("create", &|| Ok(())),
        ("write", &|| file.pwrite(b"more", 0).map(drop)),
        ("truncate", &|| file.truncate(page + 5)),
        ("punch a hole", &|| node.fallocate(punch, 0, page as u64)),
        ("allocate", &|| {
            node.fallocate(FallocFlags::empty(), 0, 3 * page as u64)
        }),
        ("chmod", &|| path.chmod(&world.cred, 0o600)),
        ("chown", &|| path.chown(&world.cred, Some(5), None)),
        ("an attribute", &|| node.setxattr(b"trusted.a", b"1", 0)),
        ("no attribute", &|| node.removexattr(b"trusted.a")),
        ("an ACL", &|| {
            path.set_acl(&world.cred, AclKind::Access, b"")
        }),
        ("flags", &|| {
            path.set_file_flags(&world.cred, vfs::flags::NODUMP)
        }),
        ("link", &|| world.link("/d/f", "/d/g")),
        ("unlink", &|| world.unlink("/d/g")),
        ("atime", &|| {
            let old = Timespec {
                tv_sec: 1,
                tv_nsec: 0,
            };
            path.set_times(&world.cred, Some(TimeSet::At(old)), None)
        }),
        ("a day", &|| {
            world.clock.advance(86400);
            Ok(())
        }),
    ];
    for (what, change) in changes {
        world.clock.advance(10);
        change().unwrap_or_else(|err| panic!("{what}: {err:?}"));
        assert!(moves(), "a read after {what}");
        assert!(!moves(), "the read after it");
    }
    rule(MountFlags::default()).unwrap();
    assert!(moves() && moves(), "strictatime");
    path.set_file_flags(&world.cred, vfs::flags::NOATIME)
        .unwrap();
    assert!(!moves(), "a file with the noatime flag");
    path.set_file_flags(&world.cred, 0).unwrap();
    rule(MountFlags::NOATIME).unwrap();
    assert!(!moves(), "noatime");
}

#[test]
fn utimensat_permissions() {
    let world = World::new();
    world.write_file("/f", b"");
    let file = world.lookup("/f").unwrap();
    file.chmod(&world.cred, 0o666).unwrap();
    let when = Timespec {
        tv_sec: 42,
        tv_nsec: 7,
    };
    let alice = user(1000);
    assert_eq!(
        file.set_times(&alice, Some(TimeSet::At(when)), None),
        Err(Errno::EPERM)
    );
    file.set_times(&alice, Some(TimeSet::Now), Some(TimeSet::Now))
        .unwrap();
    file.set_times(&world.cred, Some(TimeSet::At(when)), None)
        .unwrap();
    assert_eq!(file.stat().atime, when);
    file.chmod(&world.cred, 0o644).unwrap();
    let now = Some(TimeSet::Now);
    assert_eq!(file.set_times(&alice, now, now), Err(Errno::EACCES));
    assert_eq!(file.set_times(&alice, now, None), Err(Errno::EPERM));
}

#[test]
fn character_devices_open_through_the_kernel() {
    let world = World::new();
    let caller = world.caller();
    world
        .vfs
        .mknodat(&caller, AT_FDCWD, b"/null", 0o020666, NULL_DEV)
        .unwrap();
    world
        .vfs
        .mknodat(
            &caller,
            AT_FDCWD,
            b"/nodriver",
            0o020666,
            vfs::Dev::new(9, 9),
        )
        .unwrap();
    let fd = world.open("/null", RDWR, 0).unwrap();
    let null = world.file(fd);
    assert_eq!(null.write(b"discarded"), Ok(9));
    assert_eq!(null.read(&mut [0; 8]), Ok(0));
    assert_eq!(null.pread(&mut [0; 8], 0), Err(Errno::ESPIPE));
    assert_eq!(null.seek(0, Whence::Set), Err(Errno::ESPIPE));
    assert_eq!(null.ioctl(0x5401, 0), Err(Errno::ENOTTY));
    assert_eq!(null.poll(), PollEvents::IN | PollEvents::OUT);
    assert_eq!(world.open("/nodriver", RDONLY, 0).err(), Some(Errno::ENXIO));

    // The driver hears of the last close, not of each descriptor's.
    let dup = world.files.dup(fd).unwrap();
    drop(null);
    world.files.close(fd).unwrap();
    assert_eq!(world.special.releases.load(Ordering::Relaxed), 0);
    world.files.close(dup).unwrap();
    assert_eq!(world.special.releases.load(Ordering::Relaxed), 1);
}

#[test]
fn fifos_open_the_kernels_pipe() {
    let world = World::new();
    world
        .vfs
        .mknodat(&world.caller(), AT_FDCWD, b"/fifo", 0o010644, NULL_DEV)
        .unwrap();
    let writer = world.file(world.open("/fifo", WRONLY, 0).unwrap());
    let reader = world.file(
        world
            .open("/fifo", RDONLY | OpenFlags::O_NONBLOCK, 0)
            .unwrap(),
    );
    assert_eq!(reader.read(&mut [0; 4]), Err(Errno::EAGAIN));
    writer.write(b"through").unwrap();
    let mut buf = [0; 16];
    assert_eq!(reader.read(&mut buf), Ok(7));
    assert_eq!(&buf[..7], b"through");
    // O_TRUNC does not apply to a FIFO, and a socket cannot be opened.
    assert!(world.open("/fifo", WRONLY | OpenFlags::O_TRUNC, 0).is_ok());
    world
        .vfs
        .mknodat(&world.caller(), AT_FDCWD, b"/sock", 0o140644, NULL_DEV)
        .unwrap();
    assert_eq!(world.open("/sock", RDONLY, 0).err(), Some(Errno::ENXIO));
}

#[test]
fn file_pages_back_reads_and_writes() {
    let world = World::new();
    let file = world.file(world.open("/f", CREAT | RDWR, 0o644).unwrap());
    file.pwrite(b"page two", 2 * PAGE_SIZE as i64).unwrap();
    let inode = file.path().unwrap().inode().clone();
    let page_at = |index: u64, create: bool| {
        let mut address = None;
        inode
            .with_page(index, create, &mut |page| {
                address = page.map(|page| page.as_ptr() as usize)
            })
            .map(|()| address)
    };
    assert_eq!(page_at(0, false), Ok(None));
    let page = page_at(2, false).unwrap().unwrap();
    assert_eq!(page % PAGE_SIZE, 0);
    // SAFETY: the page is PAGE_SIZE bytes and nothing else writes it here.
    let bytes = unsafe { std::slice::from_raw_parts(page as *const u8, 8) };
    assert_eq!(bytes, b"page two");
    assert_eq!(page_at(3, true), Err(Errno::ENXIO));

    // A write through a page, as a shared mapping makes, shows in reads.
    let first = page_at(0, true).unwrap().unwrap();
    // SAFETY: as above.
    unsafe { (first as *mut u8).copy_from(b"mapped".as_ptr(), 6) };
    let mut buf = [0; 6];
    file.pread(&mut buf, 0).unwrap();
    assert_eq!(&buf, b"mapped");
    assert_eq!(page_at(0, false), Ok(Some(first)));

    let mut present = Vec::new();
    inode
        .with_pages(0..8, &mut |index, _| present.push(index))
        .unwrap();
    assert_eq!(present, [0, 2]);
    file.truncate(PAGE_SIZE as i64).unwrap();
    assert_eq!(page_at(2, false), Err(Errno::ENXIO));

    let dir = world.lookup("/").unwrap();
    assert_eq!(
        dir.inode().with_page(0, false, &mut |_| {}),
        Err(Errno::ENODEV)
    );
}

#[test]
fn fallocate_makes_room_and_holes() {
    let world = World::new();
    let file = world.file(world.open("/f", CREAT | RDWR, 0o644).unwrap());
    let inode = file.path().unwrap().inode().clone();
    let page = PAGE_SIZE as u64;
    let pages = || {
        let mut present = Vec::new();
        let note = &mut |index, _: &vfs::Page| present.push(index);
        inode.with_pages(0..16, note).unwrap();
        (file.path().unwrap().stat().size as u64, present)
    };
    let keep = FallocFlags::FALLOC_FL_KEEP_SIZE;
    let punch = FallocFlags::FALLOC_FL_PUNCH_HOLE | keep;
    let grow = FallocFlags::empty();

    inode.fallocate(grow, 10, page).unwrap();
    assert_eq!(pages(), (page + 10, vec![0, 1]));
    inode.fallocate(keep, 3 * page, page).unwrap();
    assert_eq!(pages(), (page + 10, vec![0, 1]), "the end stays");
    let blocks = file.path().unwrap().stat().blocks;
    assert_eq!(blocks, 3 * page as i64 / 512, "room past the end");
    inode.fallocate(grow, 0, 10).unwrap();
    assert_eq!(pages().0, page + 10, "room within the file");

    file.pwrite(&vec![7; 4 * PAGE_SIZE], 0).unwrap();
    let zeros = || {
        let mut bytes = vec![0; 4 * PAGE_SIZE];
        assert_eq!(file.pread(&mut bytes, 0), Ok(4 * PAGE_SIZE));
        let first = bytes.iter().position(|&byte| byte == 0);
        let last = bytes.iter().rposition(|&byte| byte == 0);
        let inside = &bytes[first.unwrap()..=last.unwrap()];
        assert!(inside.iter().all(|&byte| byte == 0), "one hole");
        (first.unwrap(), last.unwrap() + 1)
    };
    inode.fallocate(punch, 100, 20).unwrap();
    assert_eq!(zeros(), (100, 120), "within a page");
    file.pwrite(&[7; 20], 100).unwrap();
    inode.fallocate(punch, page - 5, 10).unwrap();
    assert_eq!(zeros(), (PAGE_SIZE - 5, PAGE_SIZE + 5), "across two");
    assert_eq!(pages().1, [0, 1, 2, 3]);
    inode.fallocate(punch, page - 5, 2 * page + 5).unwrap();
    assert_eq!(zeros(), (PAGE_SIZE - 5, 3 * PAGE_SIZE), "whole pages");
    assert_eq!(pages(), (4 * page, vec![0, 3]));
    inode.fallocate(punch, 3 * page, 100 * page).unwrap();
    assert_eq!(pages(), (4 * page, vec![0]), "past the end");

    let zero = FallocFlags::FALLOC_FL_ZERO_RANGE;
    for refused in [FallocFlags::FALLOC_FL_PUNCH_HOLE, zero] {
        assert_eq!(inode.fallocate(refused, 0, 1), Err(Errno::EOPNOTSUPP));
    }
    assert_eq!(inode.fallocate(grow, u64::MAX, 1), Err(Errno::EFBIG));
}

#[test]
fn fallocate_takes_all_its_room_or_none() {
    struct Tight;
    impl Host for Tight {
        fn now(&self) -> Timespec {
            Timespec::default()
        }
        fn free_pages(&self) -> u64 {
            4
        }
    }
    let fs = Tmpfs::new(Dev::new(0, 9), Arc::new(Tight), 0o755);
    let inode = fs
        .unnamed_file(0o600, 0, 0, false, abi::Seals::empty())
        .unwrap();
    let page = PAGE_SIZE as u64;
    let grow = FallocFlags::empty();
    assert_eq!(inode.fallocate(grow, 0, 5 * page), Err(Errno::ENOSPC));
    assert_eq!(inode.metadata().size, 0);
    assert_eq!(inode.fallocate(grow, 0, 3 * page), Ok(()));
    assert_eq!(inode.fallocate(grow, 0, 7 * page), Ok(()), "four more");
    assert_eq!(inode.metadata().size, 7 * page);
}

#[test]
fn a_tmpfs_write_copies_straight_into_its_pages() {
    let world = World::new();
    let fs = world.tmpfs(9);
    let inode = fs
        .unnamed_file(0o600, 0, 0, false, abi::Seals::empty())
        .unwrap();
    let page = PAGE_SIZE as u64;
    let read = |offset: u64, len: usize| {
        let mut bytes = vec![1; len];
        let count = inode.read_at(offset, &mut bytes).unwrap();
        bytes.truncate(count);
        bytes
    };
    // Memory that others used before shows up in no part of a page.
    drop((0..64).map(|_| vec![0xffu8; PAGE_SIZE]).collect::<Vec<_>>());
    let part = inode.write_at(WriteAt::Offset(page + 5), &[7; 3]);
    assert_eq!(part, Ok((3, page + 8)));
    let mut wanted = vec![0; PAGE_SIZE + 8];
    wanted[PAGE_SIZE + 5..].fill(7);
    assert_eq!(read(0, 3 * PAGE_SIZE), wanted);
    let byte_after = |at: u64| {
        inode.write_at(WriteAt::Offset(at), &[2]).unwrap();
        read(at - 1, 1)
    };
    assert_eq!(byte_after(2 * page), [0], "past the old end");

    // A source that ends early ends the write, in an old page and a new one.
    let ends_at = |end: usize| {
        move |done: usize, dst: &mut [u8]| {
            let count = dst.len().min(end - done);
            dst[..count].fill(9);
            Ok(count)
        }
    };
    let at = WriteAt::Offset(0);
    let written = inode.write_from(at, 8 * PAGE_SIZE, &mut ends_at(5 * PAGE_SIZE + 9));
    assert_eq!(written, Ok((5 * PAGE_SIZE + 9, 5 * page + 9)));
    assert_eq!(inode.metadata().size, 5 * page + 9);
    let nothing = inode.write_from(WriteAt::End, 10, &mut ends_at(0));
    assert_eq!(nothing, Err(Errno::EFAULT));
    assert_eq!(inode.metadata().size, 5 * page + 9);

    // A source that is a mapping of the file fills a hole that the write is
    // about to fill, and what it put around the write stays.
    inode.write_at(WriteAt::Offset(8 * page - 1), &[1]).unwrap();
    let mut faulting = |_: usize, dst: &mut [u8]| {
        let store = |page: Option<&vfs::Page>| {
            // SAFETY: the page is whole, and the file keeps it.
            unsafe { page.unwrap().as_ptr().write_bytes(3, PAGE_SIZE) }
        };
        inode.with_page(6, true, &mut { store })?;
        dst.fill(4);
        Ok(dst.len())
    };
    let written = inode.write_from(WriteAt::Offset(6 * page + 10), 20, &mut faulting);
    assert_eq!(written, Ok((20, 6 * page + 30)));
    let mut wanted = vec![3; PAGE_SIZE];
    wanted[10..30].fill(4);
    assert_eq!(read(6 * page, PAGE_SIZE), wanted);
    assert_eq!(inode.metadata().blocks, 8 * 8);
}

#[test]
fn stat_and_statx_describe_the_file() {
    let world = World::new();
    world.write_file("/f", b"twelve bytes");
    let path = world.lookup("/f").unwrap();
    let stat = path.stat();
    assert_eq!(stat.mode, 0o100644);
    assert_eq!((stat.size, stat.nlink, stat.uid, stat.gid), (12, 1, 0, 0));
    assert_eq!((stat.blksize, stat.blocks), (4096, 8));
    assert_eq!(stat.dev, vfs::Dev::new(0, 1).encode());
    let statx = path.statx(0);
    assert_eq!(statx.stx_mask & 0x7ff, 0x7ff);
    assert_eq!(statx.stx_mode as u32, stat.mode);
    assert_eq!(statx.stx_ino, stat.ino);
    assert_eq!(statx.stx_size, 12);
    assert_eq!(statx.stx_mnt_id, path.mount_id());
    assert_eq!((statx.stx_dev_major, statx.stx_dev_minor), (0, 1));
    assert_eq!(statx.stx_mtime.tv_sec, stat.mtime.tv_sec);
}

#[test]
fn device_numbers_encode_like_glibc() {
    assert_eq!(vfs::Dev::new(1, 3).encode(), 0x103);
    assert_eq!(vfs::Dev::new(4, 64).encode(), 0x440);
    let big = vfs::Dev::new(0x12345, 0x6789a);
    assert_eq!(big.encode(), 0x0001_2000_6783_459a);
    assert_eq!(vfs::Dev::decode(big.encode()), big);
}

#[test]
fn files_without_a_path_stat_as_their_inode() {
    struct Fifo;
    impl vfs::FileOps for Fifo {
        fn read(&self, _: &vfs::OpenFile, _: &mut [u8]) -> vfs::Result<usize> {
            Ok(0)
        }
        fn write(&self, _: &vfs::OpenFile, buf: &[u8]) -> vfs::Result<usize> {
            Ok(buf.len())
        }
        fn poll(&self, _: &vfs::OpenFile) -> vfs::PollEvents {
            vfs::PollEvents::OUT
        }
        fn inode(&self) -> vfs::AnonymousInode {
            vfs::AnonymousInode {
                mode: 0o010600,
                dev: vfs::Dev::new(0, 14),
                ino: 7,
                uid: 3,
                gid: 4,
            }
        }
    }
    let fifo = vfs::OpenFile::anonymous(std::sync::Arc::new(Fifo), abi::OpenFlags::O_RDWR).unwrap();
    let stat = fifo.stat();
    assert_eq!((stat.mode, stat.ino, stat.nlink), (0o010600, 7, 1));
    assert_eq!((stat.uid, stat.gid), (3, 4));
    assert_eq!(stat.dev, vfs::Dev::new(0, 14).encode());
    let statx = fifo.statx(0);
    assert_eq!((statx.stx_mode, statx.stx_ino), (0o010600, 7));
    assert_eq!((statx.stx_dev_major, statx.stx_dev_minor), (0, 14));
}

/// A file that keeps the last bytes written to it, and copies what it moves if
/// it says so.
struct Echo {
    copies: bool,
    kept: std::sync::Mutex<Vec<u8>>,
}

impl vfs::FileOps for Echo {
    fn copies(&self) -> bool {
        self.copies
    }
    fn read(&self, _: &vfs::OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let kept = self.kept.lock().unwrap();
        let len = kept.len().min(buf.len());
        buf[..len].copy_from_slice(&kept[..len]);
        Ok(len)
    }
    fn write(&self, _: &vfs::OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        *self.kept.lock().unwrap() = buf.to_vec();
        Ok(buf.len())
    }
    fn poll(&self, _: &vfs::OpenFile) -> vfs::PollEvents {
        vfs::PollEvents::OUT
    }
}

#[test]
fn a_file_that_copies_gets_few_bytes_at_once() {
    let open = |copies, flags| {
        let echo = Echo {
            copies,
            kept: Default::default(),
        };
        vfs::OpenFile::anonymous(Arc::new(echo), flags).unwrap()
    };
    let file = open(true, RDWR);
    let bytes: Vec<u8> = (0..100).collect();
    for len in 0..bytes.len() {
        let write = |readable: usize| {
            file.write_from(file.flags(), len, &mut |done, dst: &mut [u8]| {
                assert_eq!((done, dst.len()), (0, len));
                let len = len.min(readable);
                dst[..len].copy_from_slice(&bytes[..len]);
                Ok(len)
            })
        };
        // More than a few go in a buffer that the caller makes.
        if len > 64 {
            assert!(write(len).is_none());
            file.write(&bytes[..len]).unwrap();
        } else {
            assert_eq!(write(len), Some(Ok(len)));
        }
        let mut got = Vec::new();
        let read = file.read_to(100, &mut |piece| {
            got.extend_from_slice(piece);
            Ok(piece.len())
        });
        assert_eq!((read, &got[..]), (Ok(len), &bytes[..len]));
        let few = file.read_to(3, &mut |piece| {
            assert_eq!(piece, &bytes[..len.min(3)]);
            Ok(piece.len())
        });
        assert_eq!(few, Ok(len.min(3)));
        if (1..=64).contains(&len) {
            assert_eq!(write(len - 1), Some(Err(Errno::EFAULT)));
            let kept = file.read_to(100, &mut |piece| Ok(piece.len()));
            assert_eq!(kept, Ok(len), "a write that failed left something");
        }
    }

    let fill = &mut |_: usize, dst: &mut [u8]| Ok(dst.len());
    let keeps = open(false, RDWR);
    assert!(keeps.write_from(RDWR, 1, fill).is_none());
    let read_only = open(true, abi::OpenFlags::O_RDONLY);
    let refused = read_only.write_from(read_only.flags(), 1, fill);
    assert_eq!(refused, Some(Err(Errno::EBADF)));
}

#[test]
fn an_unnamed_file_takes_seals_and_keeps_them() {
    use abi::Seals;
    let world = World::new();
    let fs = world.tmpfs(9);
    let root = Vfs::detached(fs.clone());
    let inode = fs.unnamed_file(0o777, 0, 0, true, Seals::empty()).unwrap();
    let path = root.unnamed(b"memfd:test", inode.clone());
    assert_eq!(path.name_from(&world.vfs.root()), b"/memfd:test");
    assert!(path.is_unlinked());
    let file = vfs::OpenFile::regular(path, RDWR).unwrap();
    assert_eq!(file.write(b"sealed"), Ok(6));

    assert_eq!(inode.map_writable(), Ok(()));
    assert_eq!(inode.add_seals(Seals::F_SEAL_WRITE), Err(Errno::EBUSY));
    inode.unmap_writable();
    inode
        .add_seals(Seals::F_SEAL_SHRINK | Seals::F_SEAL_GROW)
        .unwrap();
    assert_eq!(file.truncate(2), Err(Errno::EPERM));
    assert_eq!(file.truncate(100), Err(Errno::EPERM));
    assert_eq!(
        file.pwrite(b"!", 6),
        Err(Errno::EPERM),
        "a write past the end grows"
    );
    assert_eq!(
        file.pwrite(b"S", 0),
        Ok(1),
        "a write inside the file is fine"
    );
    inode
        .add_seals(Seals::F_SEAL_WRITE | Seals::F_SEAL_SEAL)
        .unwrap();
    assert_eq!(file.pwrite(b"s", 0), Err(Errno::EPERM));
    assert_eq!(inode.map_writable(), Err(Errno::EPERM));
    assert_eq!(inode.add_seals(Seals::F_SEAL_EXEC), Err(Errno::EPERM));
    assert_eq!(inode.seals().map(|seals| seals.0), Ok(0xf));

    let named = world.file(world.open("/plain", CREAT | RDWR, 0o644).unwrap());
    let plain = named.path().unwrap().inode();
    assert_eq!(plain.seals(), Ok(Seals::F_SEAL_SEAL));
    assert_eq!(plain.add_seals(Seals::F_SEAL_GROW), Err(Errno::EPERM));
}

/// A mapping that was there before the seal is there under the next kernel, too.
#[test]
fn a_seal_leaves_the_mappings_before_it() {
    use abi::Seals;
    let fs = World::new().tmpfs(9);
    let inode = fs.unnamed_file(0o600, 0, 0, true, Seals::empty()).unwrap();
    inode.add_seals(Seals::F_SEAL_FUTURE_WRITE).unwrap();
    assert_eq!(inode.map_writable(), Err(Errno::EPERM));
    assert_eq!(inode.map_writable_again(), Ok(()));
    assert_eq!(inode.add_seals(Seals::F_SEAL_WRITE), Err(Errno::EBUSY));
    inode.unmap_writable();
    assert_eq!(inode.add_seals(Seals::F_SEAL_WRITE), Ok(()));
}

#[test]
fn a_sealed_program_stays_what_it_is() {
    use abi::Seals;
    let fs = World::new().tmpfs(9);
    let sealed = |perm| {
        let inode = fs.unnamed_file(perm, 0, 0, true, Seals::empty()).unwrap();
        inode.add_seals(Seals::F_SEAL_EXEC).unwrap();
        inode.seals().unwrap().0
    };
    assert_eq!(sealed(0o666), Seals::F_SEAL_EXEC.0);
    // The seals against shrinking, growing and both ways of writing.
    assert_eq!(sealed(0o700), Seals::F_SEAL_EXEC.0 | 0x1e);
}

#[test]
fn a_lease_sees_opens_in_progress_and_forgets_failed_ones() {
    fn refuse(inode: &Arc<dyn vfs::Inode>, write: bool, nonblocking: bool) -> vfs::Result<()> {
        assert_eq!(
            vfs::FileUsage::check_lease(inode, true, refuse),
            Err(Errno::EAGAIN)
        );
        if write {
            assert_eq!(
                vfs::FileUsage::check_lease(inode, false, refuse),
                Err(Errno::EAGAIN)
            );
        }
        Err(if nonblocking {
            Errno::EAGAIN
        } else {
            Errno::EINTR
        })
    }

    let world = World::new();
    world.write_file("/f", b"data");
    let path = world.lookup("/f").unwrap();
    let inode = path.inode();
    let fd = world.open("/f", RDONLY, 0).unwrap();
    let file = world.file(fd);
    world.files.close(fd).unwrap();
    vfs::FileUsage::check_lease(inode, true, refuse).unwrap();
    assert_eq!(world.open("/f", RDONLY, 0), Err(Errno::EINTR));
    assert_eq!(
        world.open("/f", WRONLY | OpenFlags::O_NONBLOCK, 0),
        Err(Errno::EAGAIN)
    );
    assert_eq!(path.truncate(&world.cred, 0), Err(Errno::EINTR));
    assert_eq!(path.stat().size, 4);
    vfs::FileUsage::check_lease(inode, true, refuse).unwrap();
    vfs::FileUsage::check_lease(inode, false, refuse).unwrap();
    drop(file);
    path.run().unwrap();
}

#[test]
fn an_open_and_a_lease_cannot_pass_each_other() {
    use std::sync::{mpsc, Mutex};
    use std::time::Duration;

    // Stand in for the kernel's per-inode lease lock and its list of
    // grants. The breaker has counted the opener but needs this lock
    // before it can look at the grant.
    static HELD: Mutex<bool> = Mutex::new(false);
    static COUNTED: Mutex<Option<mpsc::Sender<()>>> = Mutex::new(None);
    fn check(_: &Arc<dyn vfs::Inode>, _: bool, _: bool) -> vfs::Result<()> {
        COUNTED.lock().unwrap().take().unwrap().send(()).unwrap();
        if *HELD.lock().unwrap() {
            Err(Errno::EAGAIN)
        } else {
            Ok(())
        }
    }

    let world = World::new();
    for grant_first in [false, true] {
        let name = if grant_first { "/grant" } else { "/open" };
        let fd = world.open(name, CREAT | RDONLY, 0o600).unwrap();
        let path = world.lookup(name).unwrap();
        let inode = path.inode();
        std::thread::scope(|scope| {
            let (send, counted) = mpsc::channel();
            *COUNTED.lock().unwrap() = Some(send);
            let mut held = HELD.lock().unwrap();
            // Install the hook while holding the mock lease lock. Once
            // counted, the opener must take that lock to inspect HELD.
            vfs::FileUsage::check_lease(inode, true, check).unwrap();
            let opening = scope.spawn(|| world.open(name, WRONLY, 0));
            counted.recv_timeout(Duration::from_secs(10)).unwrap();
            if grant_first {
                *held = true;
                drop(held);
                assert_eq!(opening.join().unwrap(), Err(Errno::EAGAIN));
            } else {
                // Pause the writer between counting and checking. Even
                // a read lease must see it before it finishes opening.
                assert_eq!(
                    vfs::FileUsage::check_lease(inode, false, check),
                    Err(Errno::EAGAIN)
                );
                assert_eq!(
                    vfs::FileUsage::check_lease(inode, true, check),
                    Err(Errno::EAGAIN)
                );
                drop(held);
                world.files.close(opening.join().unwrap().unwrap()).unwrap();
            }
        });
        world.files.close(fd).unwrap();
    }
}

/// A disk of 1000 bytes that counts how often it is made durable.
struct Disk {
    syncs: std::sync::atomic::AtomicUsize,
    fails: bool,
}

impl vfs::FileOps for Disk {
    fn read(&self, _: &vfs::OpenFile, _: &mut [u8]) -> vfs::Result<usize> {
        Err(vfs::Errno::ESPIPE)
    }
    fn write(&self, _: &vfs::OpenFile, _: &[u8]) -> vfs::Result<usize> {
        Err(vfs::Errno::ESPIPE)
    }
    fn size(&self) -> Option<u64> {
        Some(1000)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> vfs::Result<usize> {
        match 1000u64.saturating_sub(offset) {
            0 if !buf.is_empty() => Err(vfs::Errno::ENOSPC),
            room => Ok(buf.len().min(room as usize)),
        }
    }
    fn sync(&self) -> vfs::Result<()> {
        self.syncs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match self.fails {
            true => Err(vfs::Errno::EIO),
            false => Ok(()),
        }
    }
    fn poll(&self, _: &vfs::OpenFile) -> vfs::PollEvents {
        vfs::PollEvents::OUT
    }
}

#[test]
fn a_disk_is_durable_after_a_write_that_asks_for_it() {
    use abi::OpenFlags;
    let open = |flags, fails| {
        let disk = std::sync::Arc::new(Disk {
            syncs: Default::default(),
            fails,
        });
        let file = vfs::OpenFile::anonymous(disk.clone(), OpenFlags::O_RDWR | flags).unwrap();
        let syncs = move || disk.syncs.swap(0, std::sync::atomic::Ordering::Relaxed);
        (file, syncs)
    };
    for flags in [OpenFlags::O_DSYNC, OpenFlags::O_SYNC] {
        let (file, syncs) = open(flags, false);
        assert_eq!((file.write(&[1; 10]), syncs()), (Ok(10), 1));
        assert_eq!((file.pwrite(&[1; 10], 0), syncs()), (Ok(10), 1));
        // A short write, one of nothing and one that fails.
        assert_eq!((file.pwrite(&[1; 10], 995), syncs()), (Ok(5), 1));
        assert_eq!((file.pwrite(&[], 0), syncs()), (Ok(0), 0));
        assert_eq!(
            (file.pwrite(&[1; 10], 1000), syncs()),
            (Err(vfs::Errno::ENOSPC), 0)
        );
        // For one write of a file that does not ask.
        let (file, syncs) = open(OpenFlags::empty(), false);
        assert_eq!((file.write(&[1; 10]), syncs()), (Ok(10), 0));
        assert_eq!((file.write_as(flags, &[1; 10]), syncs()), (Ok(10), 1));
        // The write is lost with the flush, and the offset stays.
        let (file, syncs) = open(flags, true);
        assert_eq!((file.write(&[1; 10]), syncs()), (Err(vfs::Errno::EIO), 1));
        assert_eq!(file.seek(0, vfs::Whence::Cur), Ok(0));
    }
}

/// A filesystem may ask for the bytes of a write in any order, and again for
/// those it has had.
#[test]
fn pieces_of_a_write_are_found_by_their_place() {
    let whole: Vec<u8> = (0..=255).collect();
    let pieces = [
        &whole[..7],
        &whole[7..100],
        &[],
        &whole[100..101],
        &whole[101..],
    ];
    let asked = |skip: usize, len: usize| {
        let mut to = vec![0; len];
        let filled = copy_pieces(&pieces, skip, &mut to);
        assert_eq!(filled, len.min(whole.len() - skip), "{len} from {skip}");
        assert_eq!(to[..filled], whole[skip..][..filled], "{len} from {skip}");
    };
    for (skip, len) in [(100, 60), (0, 100), (100, 60), (6, 2), (0, 256), (250, 9)] {
        asked(skip, len);
    }
    for skip in 0..=whole.len() {
        for len in [0, 1, 94, 256] {
            asked(skip, len);
        }
    }
}
