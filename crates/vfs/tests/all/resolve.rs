use crate::common;

use abi::{AtFlags, OpenFlags, AT_FDCWD};
use common::*;
use vfs::{Access, Cred, Errno, FileType};

fn tree() -> World {
    let world = World::new();
    world.mkdir("/a").unwrap();
    world.mkdir("/a/b").unwrap();
    world.write_file("/a/b/file", b"data");
    world
}

#[test]
fn dot_and_dotdot_components_resolve_like_linux() {
    let world = tree();
    let ino = world.stat("/a/b/file").unwrap().ino;
    assert_eq!(world.stat("/a/./b/../b/file").unwrap().ino, ino);
    assert_eq!(world.stat("//a//b///file").unwrap().ino, ino);
    assert_eq!(world.stat("/../../a/b/file").unwrap().ino, ino);
    world.chdir("/a/b").unwrap();
    assert_eq!(world.stat("file").unwrap().ino, ino);
    assert_eq!(world.stat("../b/./file").unwrap().ino, ino);
    assert_eq!(world.stat("..").unwrap().ino, world.stat("/a").unwrap().ino);
}

#[test]
fn missing_and_non_directory_components() {
    let world = tree();
    assert_eq!(world.stat("/a/missing").err(), Some(Errno::ENOENT));
    assert_eq!(world.stat("/a/missing/x").err(), Some(Errno::ENOENT));
    assert_eq!(world.stat("/a/b/file/x").err(), Some(Errno::ENOTDIR));
    assert_eq!(world.stat("/a/b/file/.").err(), Some(Errno::ENOTDIR));
    assert_eq!(world.stat("/a/b/file/..").err(), Some(Errno::ENOTDIR));
}

#[test]
fn trailing_slash_demands_a_directory() {
    let world = tree();
    assert_eq!(world.stat("/a/b/file/").err(), Some(Errno::ENOTDIR));
    assert!(world.stat("/a/b/").is_ok());
    world.symlink("/a/b", "/dirlink").unwrap();
    world.symlink("/a/b/file", "/filelink").unwrap();
    // A trailing slash follows a final symlink even with AT_SYMLINK_NOFOLLOW.
    let through = world.lstat("/dirlink/").unwrap();
    assert_eq!(through.ino, world.stat("/a/b").unwrap().ino);
    assert_eq!(world.lstat("/filelink/").err(), Some(Errno::ENOTDIR));
    assert_eq!(
        world.open("/a/b/file/", RDONLY, 0).err(),
        Some(Errno::ENOTDIR)
    );
    assert_eq!(
        world.open("/a/new/", CREAT | WRONLY, 0o644).err(),
        Some(Errno::EISDIR)
    );
}

#[test]
fn empty_path_needs_at_empty_path() {
    let world = tree();
    let caller = world.caller();
    assert_eq!(
        world
            .vfs
            .lookup(&caller, AT_FDCWD, b"", AtFlags::empty())
            .err(),
        Some(Errno::ENOENT)
    );
    let fd = world.open("/a/b/file", RDONLY, 0).unwrap();
    let same = world
        .vfs
        .lookup(&caller, fd, b"", AtFlags::AT_EMPTY_PATH)
        .unwrap();
    assert_eq!(same.stat().ino, world.stat("/a/b/file").unwrap().ino);
    let cwd = world
        .vfs
        .lookup(&caller, AT_FDCWD, b"", AtFlags::AT_EMPTY_PATH)
        .unwrap();
    assert_eq!(cwd.stat().ino, world.stat("/").unwrap().ino);
}

#[test]
fn relative_names_start_at_dirfd() {
    let world = tree();
    let caller = world.caller();
    let dir = world
        .open("/a", RDONLY | OpenFlags::O_DIRECTORY, 0)
        .unwrap();
    let file = world.open("/a/b/file", RDONLY, 0).unwrap();
    let found = world
        .vfs
        .lookup(&caller, dir, b"b/file", AtFlags::empty())
        .unwrap();
    assert_eq!(found.stat().ino, world.stat("/a/b/file").unwrap().ino);
    assert_eq!(
        world
            .vfs
            .lookup(&caller, file, b"x", AtFlags::empty())
            .err(),
        Some(Errno::ENOTDIR)
    );
    assert_eq!(
        world.vfs.lookup(&caller, 77, b"x", AtFlags::empty()).err(),
        Some(Errno::EBADF)
    );
    // An absolute name ignores dirfd, even a bad one.
    assert!(world
        .vfs
        .lookup(&caller, 77, b"/a/b/file", AtFlags::empty())
        .is_ok());
    // An O_PATH descriptor works as a dirfd.
    let path_fd = world
        .open("/a/b", OpenFlags::O_PATH | OpenFlags::O_DIRECTORY, 0)
        .unwrap();
    let opened = world
        .vfs
        .openat(&caller, path_fd, b"file", RDONLY, 0)
        .unwrap();
    assert_eq!(read_to_end(&world.file(opened)), b"data");
}

#[test]
fn names_too_long() {
    let world = tree();
    let longest = "n".repeat(255);
    assert_eq!(
        world.stat(&format!("/a/{longest}")).err(),
        Some(Errno::ENOENT)
    );
    assert_eq!(
        world.stat(&format!("/a/{longest}n")).err(),
        Some(Errno::ENAMETOOLONG)
    );
    assert_eq!(
        world.stat(&format!("/a/{longest}n/file")).err(),
        Some(Errno::ENAMETOOLONG)
    );
    assert_eq!(
        world.mkdir(&format!("/{longest}n")).err(),
        Some(Errno::ENAMETOOLONG)
    );
    let path = |len: usize| format!("{}a/b/file", "/".repeat(len - 8));
    assert_eq!(path(4095).len(), 4095);
    assert!(world.stat(&path(4095)).is_ok());
    assert_eq!(world.stat(&path(4096)).err(), Some(Errno::ENAMETOOLONG));
}

#[test]
fn symlinks_resolve_from_their_directory_or_the_root() {
    let world = tree();
    world.symlink("b/file", "/a/rel").unwrap();
    world.symlink("/a/b", "/abs").unwrap();
    world.symlink("../rel", "/a/b/up").unwrap();
    world.symlink("nowhere", "/dangling").unwrap();
    let ino = world.stat("/a/b/file").unwrap().ino;
    assert_eq!(world.stat("/a/rel").unwrap().ino, ino);
    assert_eq!(world.stat("/abs/file").unwrap().ino, ino);
    assert_eq!(world.stat("/a/b/up").unwrap().ino, ino);
    assert_eq!(world.read_file("/abs/up").unwrap(), b"data");
    assert_eq!(world.stat("/dangling").err(), Some(Errno::ENOENT));
    let link = world.lstat("/dangling").unwrap();
    assert_eq!(FileType::from_mode(link.mode), Some(FileType::Symlink));
    assert_eq!(link.size, 7);
    let path = world
        .vfs
        .lookup(
            &world.caller(),
            AT_FDCWD,
            b"/a/rel",
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .unwrap();
    assert_eq!(path.readlink().unwrap(), b"b/file");
    assert_eq!(
        world.lookup("/a").unwrap().readlink().err(),
        Some(Errno::EINVAL)
    );
}

#[test]
fn symlink_loops_fail_with_eloop() {
    let world = tree();
    world.symlink("loop2", "/loop1").unwrap();
    world.symlink("loop1", "/loop2").unwrap();
    world.symlink("self", "/self").unwrap();
    assert_eq!(world.stat("/loop1").err(), Some(Errno::ELOOP));
    assert_eq!(world.stat("/self/x").err(), Some(Errno::ELOOP));
    assert_eq!(world.open("/loop1", RDONLY, 0).err(), Some(Errno::ELOOP));
}

#[test]
fn forty_links_resolve_and_forty_one_do_not() {
    let world = tree();
    world.symlink("/a/b/file", "/l0").unwrap();
    for i in 1..=40 {
        world
            .symlink(&format!("l{}", i - 1), &format!("/l{i}"))
            .unwrap();
    }
    // /l39 takes 40 links to reach the file, /l40 takes 41.
    assert_eq!(world.read_file("/l39").unwrap(), b"data");
    assert_eq!(world.stat("/l40").err(), Some(Errno::ELOOP));
}

#[test]
fn links_nested_forty_deep_resolve_and_forty_one_do_not() {
    let world = tree();
    // Each link is a directory on the way through the target of the one
    // before it.
    world.symlink("/a/b", "/w39").unwrap();
    for i in 0..39 {
        world
            .symlink(&format!("w{}/.", i + 1), &format!("/w{i}"))
            .unwrap();
    }
    world.symlink("w0/.", "/over").unwrap();
    assert_eq!(world.read_file("/w0/file").unwrap(), b"data");
    assert_eq!(world.stat("/over/file").err(), Some(Errno::ELOOP));
    assert_eq!(world.stat("/over").err(), Some(Errno::ELOOP));
}

#[test]
fn a_walk_goes_on_from_where_a_target_ends() {
    let world = tree();
    let file = world.stat("/a/b/file").unwrap().ino;
    world.symlink("..", "/a/b/up").unwrap();
    world.symlink("/", "/a/root").unwrap();
    world.symlink("b//", "/a/slash").unwrap();
    world.symlink("slash/up/b", "/a/chain").unwrap();
    world.symlink("chain", "/a/again").unwrap();
    world.symlink("b/file", "/a/to-file").unwrap();
    world.symlink("missing/b", "/a/broken").unwrap();
    assert_eq!(world.stat("/a/b/up/b/file").unwrap().ino, file);
    assert_eq!(world.stat("/a/root/a/b/file").unwrap().ino, file);
    assert_eq!(world.stat("/a/slash/file").unwrap().ino, file);
    assert_eq!(world.stat("/a/chain/file").unwrap().ino, file);
    assert_eq!(world.stat("/a/again/file").unwrap().ino, file);
    assert_eq!(world.stat("/a/again/../b/file").unwrap().ino, file);
    assert_eq!(world.stat("/a/again/up/again/up").unwrap().ino, {
        world.stat("/a").unwrap().ino
    });
    assert_eq!(world.stat("/a/to-file/x").err(), Some(Errno::ENOTDIR));
    assert_eq!(world.stat("/a/to-file/").err(), Some(Errno::ENOTDIR));
    assert_eq!(world.stat("/a/broken/file").err(), Some(Errno::ENOENT));
    // The last component after a target is the walk's own to create.
    let fd = world.open("/a/again/new", CREAT | WRONLY, 0o644).unwrap();
    world.file(fd).write(b"new").unwrap();
    assert_eq!(world.read_file("/a/b/new").unwrap(), b"new");
}

#[test]
fn a_path_ends_where_its_last_target_does() {
    let world = tree();
    let file = world.stat("/a/b/file").unwrap().ino;
    let (b, a) = (world.stat("/a/b").unwrap(), world.stat("/a").unwrap());
    let root = world.stat("/").unwrap().ino;
    for (target, name) in [
        ("b/file", "file"),
        ("/a/file", "whole"),
        ("up/../b/whole", "chain"),
        ("b/file/", "file-slash"),
        ("b//", "dir"),
        ("dir", "dir-again"),
        ("b/.", "dot"),
        ("b/..", "dot-dot"),
        ("/", "root"),
        ("b/missing", "broken"),
    ] {
        world.symlink(target, &format!("/a/{name}")).unwrap();
    }
    world.symlink("..", "/a/up").unwrap();
    world.symlink("../whole", "/a/b/whole").unwrap();
    for _ in 0..3 {
        let ends = |name: &str| world.stat(&format!("/a/{name}")).map(|stat| stat.ino);
        for name in ["file", "whole", "b/whole"] {
            assert_eq!(ends(name), Ok(file), "{name}");
            assert_eq!(ends(&format!("{name}/")), Err(Errno::ENOTDIR), "{name}/");
        }
        assert_eq!(ends("chain"), Err(Errno::ENOENT));
        assert_eq!(ends("file-slash"), Err(Errno::ENOTDIR));
        for name in ["dir", "dir/", "dir-again", "dot"] {
            assert_eq!(ends(name), Ok(b.ino), "{name}");
        }
        assert_eq!(ends("dot-dot"), Ok(a.ino));
        assert_eq!(ends("root"), Ok(root));
        assert_eq!(ends("root/"), Ok(root));
        assert_eq!(ends("broken"), Err(Errno::ENOENT));
        assert_ne!(world.lstat("/a/file").unwrap().ino, file);
        assert_eq!(world.lstat("/a/dir/").unwrap().ino, b.ino);
    }
}

#[test]
fn nofollow_stops_only_at_the_end_of_the_whole_path() {
    let world = tree();
    world.symlink("a/b", "/to-dir").unwrap();
    world.symlink("to-dir", "/via").unwrap();
    world.symlink("file", "/a/b/link").unwrap();
    let link = world.lstat("/a/b/link").unwrap().ino;
    let file = world.stat("/a/b/file").unwrap().ino;
    for _ in 0..3 {
        assert_eq!(world.lstat("/via/link").unwrap().ino, link);
        assert_eq!(world.stat("/via/link").unwrap().ino, file);
        assert_eq!(world.lstat("/via/link/").err(), Some(Errno::ENOTDIR));
        assert_eq!(
            world.lstat("/via/").unwrap().ino,
            world.stat("/a/b").unwrap().ino
        );
    }
    world.unlink("/a/b/link").unwrap();
    assert_eq!(world.lstat("/via/link").err(), Some(Errno::ENOENT));
    world.write_file("/a/b/link", b"replacement");
    assert_eq!(world.lstat("/via/link").unwrap().size, 11);
}

#[test]
fn o_nofollow_refuses_only_a_final_symlink() {
    let world = tree();
    world.symlink("/a/b/file", "/link").unwrap();
    world.symlink("/a/b", "/dir").unwrap();
    let nofollow = RDONLY | OpenFlags::O_NOFOLLOW;
    assert_eq!(world.open("/link", nofollow, 0).err(), Some(Errno::ELOOP));
    let fd = world.open("/dir/file", nofollow, 0).unwrap();
    assert_eq!(read_to_end(&world.file(fd)), b"data");
    // O_PATH | O_NOFOLLOW opens the link itself.
    let fd = world
        .open("/link", OpenFlags::O_PATH | OpenFlags::O_NOFOLLOW, 0)
        .unwrap();
    let file = world.file(fd);
    assert!(file.is_path_only());
    assert_eq!(file.read(&mut [0; 4]), Err(Errno::EBADF));
    let mode = file.path().unwrap().stat().mode;
    assert_eq!(FileType::from_mode(mode), Some(FileType::Symlink));
}

#[test]
fn creating_through_a_dangling_symlink_creates_its_target() {
    let world = tree();
    world.symlink("/a/b/target", "/dangling").unwrap();
    assert_eq!(
        world
            .open("/dangling", CREAT | WRONLY | OpenFlags::O_EXCL, 0o644)
            .err(),
        Some(Errno::EEXIST)
    );
    let fd = world.open("/dangling", CREAT | WRONLY, 0o644).unwrap();
    world.file(fd).write(b"made").unwrap();
    assert_eq!(world.read_file("/a/b/target").unwrap(), b"made");
    assert_eq!(
        world
            .open("/dangling", CREAT | WRONLY | OpenFlags::O_NOFOLLOW, 0o644)
            .err(),
        Some(Errno::ELOOP)
    );
}

#[test]
fn open_errors() {
    let world = tree();
    assert_eq!(
        world
            .open("/a/b/file", CREAT | OpenFlags::O_EXCL | WRONLY, 0o644)
            .err(),
        Some(Errno::EEXIST)
    );
    assert_eq!(
        world
            .open("/a/b/file", RDONLY | OpenFlags::O_DIRECTORY, 0)
            .err(),
        Some(Errno::ENOTDIR)
    );
    assert_eq!(world.open("/a", WRONLY, 0).err(), Some(Errno::EISDIR));
    assert_eq!(world.open("/a", RDWR, 0).err(), Some(Errno::EISDIR));
    assert_eq!(
        world.open("/a", CREAT | RDONLY, 0).err(),
        Some(Errno::EISDIR)
    );
    assert_eq!(
        world.open("/", CREAT | RDONLY, 0).err(),
        Some(Errno::EISDIR)
    );
    assert_eq!(
        world.open("/a/missing", RDONLY, 0).err(),
        Some(Errno::ENOENT)
    );
    assert_eq!(
        world
            .open("/a/new", CREAT | OpenFlags::O_DIRECTORY, 0o755)
            .err(),
        Some(Errno::EINVAL)
    );
    assert_eq!(world.stat("/a/new").err(), Some(Errno::ENOENT));
    let fd = world.open("/a", RDONLY, 0).unwrap();
    assert_eq!(world.file(fd).read(&mut [0; 4]), Err(Errno::EISDIR));
}

#[test]
fn umask_applies_at_create_time() {
    let world = tree();
    assert_eq!(world.fs.set_umask(0o027), 0o022);
    let fd = world.open("/a/new", CREAT | WRONLY, 0o666).unwrap();
    world.files.close(fd).unwrap();
    assert_eq!(world.stat("/a/new").unwrap().mode, 0o100640);
    world
        .vfs
        .mkdirat(&world.caller(), AT_FDCWD, b"/a/dir", 0o1777)
        .unwrap();
    assert_eq!(world.stat("/a/dir").unwrap().mode, 0o41750);
    // Opening an existing file ignores the mode.
    let fd = world.open("/a/new", CREAT | WRONLY, 0o600).unwrap();
    world.files.close(fd).unwrap();
    assert_eq!(world.stat("/a/new").unwrap().mode, 0o100640);
}

#[test]
fn mkdir_rmdir_and_unlink_errors() {
    let world = tree();
    assert_eq!(world.mkdir("/a").err(), Some(Errno::EEXIST));
    assert_eq!(world.mkdir("/a/..").err(), Some(Errno::EEXIST));
    assert_eq!(world.mkdir("/").err(), Some(Errno::EEXIST));
    world.symlink("nowhere", "/dangling").unwrap();
    assert_eq!(world.mkdir("/dangling").err(), Some(Errno::EEXIST));
    assert!(world.mkdir("/a/c/").is_ok());
    assert_eq!(world.mkdir("/a/missing/c").err(), Some(Errno::ENOENT));
    assert_eq!(world.rmdir("/a/.").err(), Some(Errno::EINVAL));
    assert_eq!(world.rmdir("/a/..").err(), Some(Errno::ENOTEMPTY));
    assert_eq!(world.rmdir("/a").err(), Some(Errno::ENOTEMPTY));
    assert_eq!(world.rmdir("/a/b/file").err(), Some(Errno::ENOTDIR));
    assert_eq!(world.unlink("/a/b").err(), Some(Errno::EISDIR));
    assert_eq!(world.unlink("/a/b/file/").err(), Some(Errno::ENOTDIR));
    assert_eq!(world.unlink("/a/b/missing").err(), Some(Errno::ENOENT));
    assert!(world.rmdir("/a/c").is_ok());
    assert_eq!(world.stat("/a/c").err(), Some(Errno::ENOENT));
    assert_eq!(world.stat("/a").unwrap().nlink, 3);
}

#[test]
fn search_permission_gates_traversal_and_root_bypasses_it() {
    let world = tree();
    let alice = user(1000);
    let caller = world.as_user(&alice);
    let lookup = |path: &[u8]| world.vfs.lookup(&caller, AT_FDCWD, path, AtFlags::empty());
    world
        .lookup("/a")
        .unwrap()
        .chmod(&world.cred, 0o700)
        .unwrap();
    assert_eq!(lookup(b"/a/b/file").err(), Some(Errno::EACCES));
    assert!(world.stat("/a/b/file").is_ok());

    world
        .lookup("/a")
        .unwrap()
        .chmod(&world.cred, 0o751)
        .unwrap();
    assert!(lookup(b"/a/b/file").is_ok());
    let file = world.lookup("/a/b/file").unwrap();
    file.chmod(&world.cred, 0o600).unwrap();
    assert_eq!(
        world
            .vfs
            .open(&caller, AT_FDCWD, b"/a/b/file", RDONLY, 0)
            .err(),
        Some(Errno::EACCES)
    );
    assert_eq!(
        world
            .vfs
            .openat(&caller, AT_FDCWD, b"/a/new", CREAT | WRONLY, 0o644)
            .err(),
        Some(Errno::EACCES)
    );

    // Group permission through a supplementary group.
    file.chown(&world.cred, None, Some(50)).unwrap();
    file.chmod(&world.cred, 0o640).unwrap();
    let member = Cred {
        groups: [50].into(),
        ..user(1000)
    };
    assert!(world
        .vfs
        .open(&world.as_user(&member), AT_FDCWD, b"/a/b/file", RDONLY, 0)
        .is_ok());

    // Root reads anything but executes only what has an execute bit.
    assert!(file
        .access(&Cred::root(), Access::READ | Access::WRITE)
        .is_ok());
    assert_eq!(file.access(&Cred::root(), Access::EXEC), Err(Errno::EACCES));
    file.chmod(&world.cred, 0o610).unwrap();
    assert!(file.access(&Cred::root(), Access::EXEC).is_ok());
    // access() checks the real ids.
    let setuid = Cred {
        uid: 1000,
        ..Cred::root()
    };
    assert!(file.access(&setuid, Access::READ).is_ok());
    assert_eq!(
        file.access(&setuid.for_access(), Access::READ),
        Err(Errno::EACCES)
    );
}
