use crate::common;

use abi::{AtFlags, OpenFlags, AT_FDCWD};
use common::*;
use vfs::{Cred, Errno, RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT, S_ISVTX};

#[test]
fn rename_replaces_a_file() {
    let world = World::new();
    world.write_file("/old", b"old");
    world.write_file("/new", b"new");
    let replaced = world.open("/new", RDONLY, 0).unwrap();
    world.rename("/old", "/new", 0).unwrap();
    assert_eq!(world.read_file("/new").unwrap(), b"old");
    assert_eq!(world.stat("/old").err(), Some(Errno::ENOENT));
    let replaced = world.file(replaced);
    assert_eq!(read_to_end(&replaced), b"new");
    assert_eq!(replaced.path().unwrap().stat().nlink, 0);
    assert!(replaced.path().unwrap().is_unlinked());
}

#[test]
fn rename_directories() {
    let world = World::new();
    world.mkdir("/a").unwrap();
    world.write_file("/a/f", b"f");
    world.mkdir("/empty").unwrap();
    world.mkdir("/full").unwrap();
    world.write_file("/full/x", b"");
    world.write_file("/file", b"");

    assert_eq!(world.rename("/a", "/full", 0), Err(Errno::ENOTEMPTY));
    assert_eq!(world.rename("/a", "/file", 0), Err(Errno::ENOTDIR));
    assert_eq!(world.rename("/file", "/empty", 0), Err(Errno::EISDIR));
    assert_eq!(world.rename("/file", "/nowhere/", 0), Err(Errno::ENOTDIR));
    assert_eq!(world.rename("/file/", "/other", 0), Err(Errno::ENOTDIR));

    world.rename("/a", "/empty", 0).unwrap();
    assert_eq!(world.read_file("/empty/f").unwrap(), b"f");
    assert_eq!(world.stat("/a").err(), Some(Errno::ENOENT));
    world.rename("/empty/", "/b/", 0).unwrap();
    assert_eq!(world.read_file("/b/f").unwrap(), b"f");
}

#[test]
fn a_directory_cannot_move_into_its_own_subtree() {
    let world = World::new();
    world.mkdir("/a").unwrap();
    world.mkdir("/a/b").unwrap();
    world.mkdir("/a/b/c").unwrap();
    assert_eq!(world.rename("/a", "/a/b/c/a", 0), Err(Errno::EINVAL));
    assert_eq!(world.rename("/a", "/a/x", 0), Err(Errno::EINVAL));
    assert_eq!(world.rename("/a/b", "/a/b/c/d", 0), Err(Errno::EINVAL));
    // Onto one of its own ancestors: that target is not empty.
    assert_eq!(world.rename("/a/b/c", "/a", 0), Err(Errno::ENOTEMPTY));
    assert_eq!(world.rename("/a/.", "/x", 0), Err(Errno::EBUSY));
    assert_eq!(world.rename("/a", "/a/b/..", 0), Err(Errno::EBUSY));
    assert!(world.stat("/a/b/c").is_ok());
}

/// A directory that moved through another mount of the filesystem is known
/// where it was in this one.
#[test]
fn a_directory_moved_through_another_mount_takes_none_above_it() {
    let world = World::new();
    let fs = world.tmpfs(5);
    for place in ["/one", "/two"] {
        world.mkdir(place).unwrap();
        let place = world.lookup(place).unwrap();
        let flags = vfs::MountFlags::default();
        world.mounts.mount(&place, fs.clone(), flags).unwrap();
    }
    for name in ["/one/a", "/one/a/deep", "/one/dir"] {
        world.mkdir(name).unwrap();
    }
    world.write_file("/one/dir/file", b"");
    world.chdir("/one/dir").unwrap();
    world.rename("/two/dir", "/two/a/deep/dir", 0).unwrap();
    for (old, new, flags) in [
        ("/one/a", "a", 0),
        ("/one/a", "a", vfs::RENAME_NOREPLACE),
        ("/one/a", "file", vfs::RENAME_EXCHANGE),
        ("file", "/one/a", vfs::RENAME_EXCHANGE),
    ] {
        let moved = world.rename(old, new, flags);
        assert_eq!(moved, Err(Errno::EINVAL), "{old} to {new}, {flags}");
    }
    assert!(world.stat("/one/a/deep/dir/file").is_ok());
}

#[test]
fn rename_noreplace_and_exchange() {
    let world = World::new();
    world.write_file("/x", b"x");
    world.mkdir("/d").unwrap();
    world.write_file("/d/inner", b"inner");
    assert_eq!(
        world.rename("/x", "/d", RENAME_NOREPLACE),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        world.rename("/x", "/missing", RENAME_EXCHANGE),
        Err(Errno::ENOENT)
    );
    assert_eq!(
        world.rename("/x", "/d", RENAME_NOREPLACE | RENAME_EXCHANGE),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        world.rename("/x", "/d", RENAME_WHITEOUT | RENAME_EXCHANGE),
        Err(Errno::EINVAL)
    );

    world.rename("/x", "/d", RENAME_EXCHANGE).unwrap();
    assert_eq!(world.read_file("/d").unwrap(), b"x");
    assert_eq!(world.read_file("/x/inner").unwrap(), b"inner");

    world.rename("/d", "/z", RENAME_NOREPLACE).unwrap();
    assert_eq!(world.read_file("/z").unwrap(), b"x");
}

#[test]
fn rename_leaves_a_whiteout() {
    let world = World::new();
    world.write_file("/x", b"x");
    world.write_file("/y", b"y");
    let spare = RENAME_WHITEOUT | RENAME_NOREPLACE;
    assert_eq!(world.rename("/x", "/y", spare), Err(Errno::EEXIST));
    world.rename("/x", "/y", RENAME_WHITEOUT).unwrap();
    assert_eq!(world.read_file("/y").unwrap(), b"x");
    let left = world.stat("/x").unwrap();
    assert_eq!((left.mode, left.rdev, left.nlink), (0o020000, 0, 1));
    // It is a file like others.
    world.unlink("/x").unwrap();
    world.mkdir("/d").unwrap();
    world.mkdir("/e").unwrap();
    world.rename("/d", "/e/d", spare).unwrap();
    assert_eq!(world.stat("/").unwrap().nlink, 3);
    assert_eq!(world.stat("/e").unwrap().nlink, 3);
    assert_eq!(world.stat("/d").unwrap().mode, 0o020000);
}

#[test]
fn exchange_moves_open_names_and_directory_links() {
    let world = World::new();
    world.mkdir("/p").unwrap();
    world.mkdir("/p/dir").unwrap();
    world.mkdir("/q").unwrap();
    world.write_file("/q/file", b"");
    world.chdir("/p/dir").unwrap();
    world.rename("/p/dir", "/q/file", RENAME_EXCHANGE).unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"/q/file");
    // The subdirectory moved from /p to /q, and its `..` with it.
    assert_eq!(world.stat("/p").unwrap().nlink, 2);
    assert_eq!(world.stat("/q").unwrap().nlink, 3);
    assert_eq!(world.stat("..").unwrap().ino, world.stat("/q").unwrap().ino);
}

#[test]
fn renaming_a_directory_across_parents_moves_its_link() {
    let world = World::new();
    world.mkdir("/p").unwrap();
    world.mkdir("/p/d").unwrap();
    world.mkdir("/q").unwrap();
    world.rename("/p/d", "/q/d", 0).unwrap();
    assert_eq!(world.stat("/p").unwrap().nlink, 2);
    assert_eq!(world.stat("/q").unwrap().nlink, 3);
    world.mkdir("/q/e").unwrap();
    world.rename("/q/d", "/q/e", 0).unwrap();
    assert_eq!(world.stat("/q").unwrap().nlink, 3);
}

#[test]
fn renaming_one_link_onto_another_of_the_same_file_does_nothing() {
    let world = World::new();
    world.write_file("/a", b"a");
    world.link("/a", "/b").unwrap();
    world.rename("/a", "/b", 0).unwrap();
    assert_eq!(world.read_file("/a").unwrap(), b"a");
    assert_eq!(world.stat("/b").unwrap().nlink, 2);
    world.rename("/a", "/a", 0).unwrap();
    assert!(world.stat("/a").is_ok());
}

#[test]
fn an_unlinked_open_file_stays_readable() {
    let world = World::new();
    world.write_file("/f", b"still here");
    let fd = world.open("/f", RDWR, 0).unwrap();
    world.unlink("/f").unwrap();
    assert_eq!(world.stat("/f").err(), Some(Errno::ENOENT));
    let file = world.file(fd);
    assert_eq!(read_to_end(&file), b"still here");
    file.write(b" and more").unwrap();
    let mut buf = [0; 64];
    let read = file.pread(&mut buf, 0).unwrap();
    assert_eq!(&buf[..read], b"still here and more");
    let stat = file.path().unwrap().stat();
    assert_eq!(stat.nlink, 0);
    assert_eq!(stat.size, 19);
    // A new file at the same name is a different file.
    world.write_file("/f", b"new");
    assert_eq!(read_to_end(&file), b"");
    assert_eq!(world.read_file("/f").unwrap(), b"new");
}

#[test]
fn hard_links_share_one_inode() {
    let world = World::new();
    world.mkdir("/d").unwrap();
    world.write_file("/a", b"shared");
    world.link("/a", "/d/b").unwrap();
    let a = world.stat("/a").unwrap();
    assert_eq!(a.nlink, 2);
    assert_eq!(world.stat("/d/b").unwrap().ino, a.ino);
    world.write_file("/d/b", b"changed");
    assert_eq!(world.read_file("/a").unwrap(), b"changed");
    world.unlink("/a").unwrap();
    assert_eq!(world.stat("/d/b").unwrap().nlink, 1);

    assert_eq!(world.link("/d", "/e"), Err(Errno::EPERM));
    assert_eq!(world.link("/d/b", "/d/b"), Err(Errno::EEXIST));
    assert_eq!(world.link("/missing", "/x"), Err(Errno::ENOENT));
    assert_eq!(world.link("/d/b", "/x/"), Err(Errno::ENOENT));
}

#[test]
fn linkat_follows_symlinks_only_when_asked() {
    let world = World::new();
    world.write_file("/target", b"t");
    world.symlink("/target", "/sym").unwrap();
    world.link("/sym", "/hard_sym").unwrap();
    assert_eq!(
        world.lstat("/hard_sym").unwrap().ino,
        world.lstat("/sym").unwrap().ino
    );
    world
        .vfs
        .linkat(
            &world.caller(),
            AT_FDCWD,
            b"/sym",
            AT_FDCWD,
            b"/hard_target",
            AtFlags::AT_SYMLINK_FOLLOW,
        )
        .unwrap();
    assert_eq!(world.stat("/target").unwrap().nlink, 2);

    // AT_EMPTY_PATH links the file open at a descriptor.
    let fd = world.open("/target", RDONLY, 0).unwrap();
    world
        .vfs
        .linkat(
            &world.caller(),
            fd,
            b"",
            AT_FDCWD,
            b"/from_fd",
            AtFlags::AT_EMPTY_PATH,
        )
        .unwrap();
    assert_eq!(world.stat("/target").unwrap().nlink, 3);
}

#[test]
fn the_sticky_bit_protects_other_users_entries() {
    let world = World::new();
    world.mkdir("/tmp").unwrap();
    world
        .lookup("/tmp")
        .unwrap()
        .chmod(&world.cred, 0o777 | S_ISVTX)
        .unwrap();
    let alice = user(1000);
    let bob = user(1001);
    let as_alice = world.as_user(&alice);
    let as_bob = world.as_user(&bob);
    let fd = world
        .vfs
        .openat(&as_alice, AT_FDCWD, b"/tmp/alice", CREAT | WRONLY, 0o666)
        .unwrap();
    world.files.close(fd).unwrap();
    assert_eq!(world.stat("/tmp/alice").unwrap().uid, 1000);
    let unlink = |caller| {
        world
            .vfs
            .unlinkat(caller, AT_FDCWD, b"/tmp/alice", AtFlags::empty())
    };
    assert_eq!(unlink(&as_bob), Err(Errno::EPERM));
    assert_eq!(
        world
            .vfs
            .renameat2(&as_bob, AT_FDCWD, b"/tmp/alice", AT_FDCWD, b"/tmp/bob", 0),
        Err(Errno::EPERM)
    );
    assert_eq!(unlink(&as_alice), Ok(()));
}

#[test]
fn removing_needs_write_permission_on_the_directory() {
    let world = World::new();
    world.mkdir("/d").unwrap();
    world.write_file("/d/f", b"");
    let alice = user(1000);
    assert_eq!(
        world
            .vfs
            .unlinkat(&world.as_user(&alice), AT_FDCWD, b"/d/f", AtFlags::empty()),
        Err(Errno::EACCES)
    );
}

#[test]
fn setgid_directories_pass_their_group_down() {
    let world = World::new();
    world.mkdir("/shared").unwrap();
    let shared = world.lookup("/shared").unwrap();
    shared.chown(&world.cred, None, Some(50)).unwrap();
    shared.chmod(&world.cred, 0o2777).unwrap();
    let alice = user(1000);
    let as_alice = world.as_user(&alice);
    world
        .vfs
        .mkdirat(&as_alice, AT_FDCWD, b"/shared/sub", 0o755)
        .unwrap();
    let fd = world
        .vfs
        .openat(&as_alice, AT_FDCWD, b"/shared/file", CREAT | WRONLY, 0o2755)
        .unwrap();
    world.files.close(fd).unwrap();
    let sub = world.stat("/shared/sub").unwrap();
    assert_eq!((sub.uid, sub.gid, sub.mode), (1000, 50, 0o42755));
    // Alice is not in group 50, so the file loses its setgid bit.
    let file = world.stat("/shared/file").unwrap();
    assert_eq!((file.gid, file.mode), (50, 0o100755));
}

#[test]
fn mknod_makes_special_files() {
    let world = World::new();
    let caller = world.caller();
    world
        .vfs
        .mknodat(&caller, AT_FDCWD, b"/fifo", 0o010644, NULL_DEV)
        .unwrap();
    world
        .vfs
        .mknodat(&caller, AT_FDCWD, b"/null", 0o020666, NULL_DEV)
        .unwrap();
    world
        .vfs
        .mknodat(&caller, AT_FDCWD, b"/plain", 0o644, NULL_DEV)
        .unwrap();
    assert_eq!(world.stat("/fifo").unwrap().mode, 0o010644);
    let null = world.stat("/null").unwrap();
    assert_eq!((null.mode, null.rdev), (0o020644, NULL_DEV.encode()));
    assert_eq!(world.stat("/plain").unwrap().mode, 0o100644);
    assert_eq!(
        world
            .vfs
            .mknodat(&caller, AT_FDCWD, b"/dir", 0o040755, NULL_DEV),
        Err(Errno::EPERM)
    );
    let alice = user(1000);
    world
        .lookup("/")
        .unwrap()
        .chmod(&world.cred, 0o777)
        .unwrap();
    assert_eq!(
        world.vfs.mknodat(
            &world.as_user(&alice),
            AT_FDCWD,
            b"/dev2",
            0o020666,
            NULL_DEV
        ),
        Err(Errno::EPERM)
    );
    assert_eq!(
        world
            .vfs
            .mknodat(&caller, AT_FDCWD, b"/null", 0o010644, NULL_DEV),
        Err(Errno::EEXIST)
    );
}

#[test]
fn chown_and_chmod_follow_ownership_rules() {
    let world = World::new();
    world
        .lookup("/")
        .unwrap()
        .chmod(&world.cred, 0o777)
        .unwrap();
    let alice = Cred {
        groups: [60].into(),
        ..user(1000)
    };
    let as_alice = world.as_user(&alice);
    let fd = world
        .vfs
        .openat(&as_alice, AT_FDCWD, b"/mine", CREAT | WRONLY, 0o755)
        .unwrap();
    world.files.close(fd).unwrap();
    let mine = world.lookup("/mine").unwrap();
    mine.chmod(&alice, 0o4755).unwrap();
    assert_eq!(mine.chown(&alice, Some(0), None), Err(Errno::EPERM));
    assert_eq!(mine.chown(&alice, None, Some(70)), Err(Errno::EPERM));
    mine.chown(&alice, None, Some(60)).unwrap();
    // chown drops setuid.
    let stat = mine.stat();
    assert_eq!((stat.gid, stat.mode), (60, 0o100755));
    assert_eq!(mine.chmod(&user(1001), 0o777), Err(Errno::EPERM));
    mine.chown(&world.cred, Some(1001), None).unwrap();
    assert_eq!(mine.stat().uid, 1001);
}

#[test]
fn o_excl_creates_only_once() {
    let world = World::new();
    let flags = CREAT | OpenFlags::O_EXCL | WRONLY;
    assert!(world.open("/once", flags, 0o644).is_ok());
    assert_eq!(world.open("/once", flags, 0o644).err(), Some(Errno::EEXIST));
}

#[test]
fn a_file_without_a_name_takes_one_later() {
    let world = World::new();
    world.mkdir("/d").unwrap();
    let unnamed = OpenFlags::O_TMPFILE | RDWR;
    let fd = world.open("/d", unnamed, 0o666).unwrap();
    let file = world.file(fd);
    file.write(b"made whole").unwrap();
    let stat = file.stat();
    assert_eq!((stat.nlink, stat.mode), (0, 0o100644));
    assert_eq!(world.list("/d"), [".", ".."]);
    let name = file.path().unwrap().name_from(&world.vfs.root());
    assert_eq!(name, format!("/d/#{}", stat.ino).into_bytes());

    let link = |caller: &vfs::Caller, fd: i32, name: &str| {
        let (name, flags) = (name.as_bytes(), AtFlags::AT_EMPTY_PATH);
        world.vfs.linkat(caller, fd, b"", AT_FDCWD, name, flags)
    };
    let root = world.caller();
    link(&root, fd, "/d/named").unwrap();
    assert_eq!(world.read_file("/d/named").unwrap(), b"made whole");
    assert_eq!(world.stat("/d/named").unwrap().nlink, 1);
    // Its last name gone, it takes no other.
    world.unlink("/d/named").unwrap();
    assert_eq!(link(&root, fd, "/d/again"), Err(Errno::ENOENT));

    let private = world
        .open("/d", unnamed | OpenFlags::O_EXCL, 0o600)
        .unwrap();
    assert_eq!(link(&root, private, "/d/private"), Err(Errno::ENOENT));

    // Another's descriptor is no way to a file, one's own is.
    world
        .lookup("/d")
        .unwrap()
        .chmod(&world.cred, 0o777)
        .unwrap();
    let alice = user(1000);
    let alice = world.as_user(&alice);
    let others = world.open("/d", unnamed, 0o666).unwrap();
    assert_eq!(link(&alice, others, "/d/others"), Err(Errno::ENOENT));
    let own = world.vfs.openat(&alice, AT_FDCWD, b"/d", unnamed, 0o600);
    link(&alice, own.unwrap(), "/d/own").unwrap();
    assert_eq!(world.stat("/d/own").unwrap().uid, 1000);

    // The root of a user namespace may link what was opened in there.
    let inside = || Cred::root().enter_new_user_ns(9).unwrap();
    let member = inside();
    let mapped = member.user_ns.clone();
    let map = b"0 0 4294967295\n";
    for kind in [cred::IdKind::User, cred::IdKind::Group] {
        mapped
            .set_map(kind, map, &Cred::root(), &Cred::root())
            .unwrap();
    }
    let member = world.as_user(&member);
    let theirs = world.vfs.openat(&member, AT_FDCWD, b"/d", unnamed, 0o600);
    let other = Cred::clone(member.cred);
    let other = world.as_user(&other);
    link(&other, theirs.unwrap(), "/d/theirs").unwrap();
    assert_eq!(link(&other, others, "/d/others"), Err(Errno::ENOENT));
}

#[test]
fn a_file_without_a_name_needs_a_directory_to_write_to() {
    let world = World::new();
    world.mkdir("/d").unwrap();
    world.write_file("/f", b"");
    let unnamed = OpenFlags::O_TMPFILE;
    let open = |path: &str, flags: OpenFlags| world.open(path, flags, 0o600).err();
    assert_eq!(open("/d", unnamed | RDONLY), Some(Errno::EINVAL));
    assert_eq!(open("/d", unnamed | CREAT | RDWR), Some(Errno::EINVAL));
    assert_eq!(
        open("/d", OpenFlags::__O_TMPFILE | RDWR),
        Some(Errno::EINVAL)
    );
    assert_eq!(open("/f", unnamed | RDWR), Some(Errno::ENOTDIR));
    assert_eq!(open("/none", unnamed | RDWR), Some(Errno::ENOENT));
    let alice = user(1000);
    let alice = world.as_user(&alice);
    let refused = world
        .vfs
        .openat(&alice, AT_FDCWD, b"/d", unnamed | RDWR, 0o600);
    assert_eq!(refused, Err(Errno::EACCES));
}

#[test]
fn a_removed_directory_takes_no_names() {
    let world = World::new();
    world.mkdir("/d").unwrap();
    world.write_file("/f", b"");
    let fd = world.open("/d", RDONLY, 0).unwrap();
    world.rmdir("/d").unwrap();
    let (root, flags) = (world.caller(), AtFlags::empty());
    let linked = world.vfs.linkat(&root, AT_FDCWD, b"/f", fd, b"g", flags);
    assert_eq!(linked, Err(Errno::ENOENT));
    let moved = world.vfs.renameat2(&root, AT_FDCWD, b"/f", fd, b"g", 0);
    assert_eq!(moved, Err(Errno::ENOENT));
    assert_eq!(world.read_file("/f").unwrap(), b"");
}

/// Directories that move across each other's parents, a directory that goes
/// while files move into it, and names that move within one directory or go,
/// all at once: no two moves leave a loop cut off from the root, no file
/// moved into a directory goes with it, and nothing deadlocks.
#[test]
fn names_change_at_once_across_directories() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    const ROUNDS: usize = 3000;
    static DONE: AtomicBool = AtomicBool::new(false);
    // A deadlock spins on a lock forever. Say so instead of hanging.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(60));
        if !DONE.load(Ordering::Relaxed) {
            eprintln!("renames and removals deadlocked");
            std::process::abort();
        }
    });
    let world = World::new();
    for dir in ["/a", "/b", "/a/c", "/b/d"] {
        world.mkdir(dir).unwrap();
    }
    world.write_file("/b/f", b"f");
    world.write_file("/a/x", b"x");
    let world = &world;
    std::thread::scope(|scope| {
        // Each would put the other's directory below its own.
        scope.spawn(|| {
            for _ in 0..ROUNDS {
                let _ = world.rename("/a/c", "/b/d/c", 0);
                let _ = world.rename("/b/d/c", "/a/c", 0);
            }
        });
        scope.spawn(|| {
            for _ in 0..ROUNDS {
                let _ = world.rename("/b/d", "/a/c/d", 0);
                let _ = world.rename("/a/c/d", "/b/d", 0);
            }
        });
        scope.spawn(|| {
            for _ in 0..ROUNDS {
                let _ = world.mkdir("/a/e");
                let _ = world.rmdir("/a/e");
            }
        });
        scope.spawn(|| {
            for _ in 0..ROUNDS {
                let _ = world.rename("/b/f", "/a/e/f", 0);
                let _ = world.rename("/a/e/f", "/b/f", 0);
            }
        });
        scope.spawn(|| {
            for _ in 0..ROUNDS {
                let _ = world.rename("/a/x", "/a/y", 0);
                let _ = world.rename("/a/y", "/a/x", 0);
            }
        });
        scope.spawn(|| {
            for _ in 0..ROUNDS {
                world.write_file("/b/g", b"g");
                let _ = world.unlink("/b/g");
            }
        });
    });
    DONE.store(true, Ordering::Relaxed);
    let found = |paths: &[&str]| paths.iter().filter(|p| world.stat(p).is_ok()).count();
    assert_eq!(found(&["/a/c", "/b/d/c"]), 1, "c is cut off");
    assert_eq!(found(&["/b/d", "/a/c/d"]), 1, "d is cut off");
    assert_eq!(found(&["/b/f", "/a/e/f"]), 1, "f is lost");
    assert_eq!(found(&["/a/x", "/a/y"]), 1, "x is lost");
}
