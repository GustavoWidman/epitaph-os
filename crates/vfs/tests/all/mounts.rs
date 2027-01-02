use crate::common;

use std::sync::Barrier;
use std::thread;

use abi::{AtFlags, AT_FDCWD};
use common::*;
use vfs::{Dev, Errno, FsContext, MountFlags};

/// A root with `/mnt` holding a second tmpfs that has `/mnt/sub/file`.
fn mounted() -> World {
    let world = World::new();
    world.mkdir("/mnt").unwrap();
    world.write_file("/mnt/hidden", b"under the mount");
    world.write_file("/top", b"top");
    let at = world.lookup("/mnt").unwrap();
    world
        .mounts
        .mount(&at, world.tmpfs(2), MountFlags::default())
        .unwrap();
    world.mkdir("/mnt/sub").unwrap();
    world.write_file("/mnt/sub/file", b"in the mount");
    world
}

#[test]
fn a_mount_covers_its_directory() {
    let world = mounted();
    assert_eq!(world.stat("/mnt/hidden").err(), Some(Errno::ENOENT));
    assert_eq!(world.read_file("/mnt/sub/file").unwrap(), b"in the mount");
    assert_eq!(world.stat("/mnt").unwrap().dev, Dev::new(0, 2).encode());
    assert_eq!(world.stat("/top").unwrap().dev, Dev::new(0, 1).encode());
    assert_ne!(
        world.lookup("/mnt").unwrap().mount_id(),
        world.lookup("/").unwrap().mount_id()
    );
    assert_eq!(
        world.lookup("/mnt/sub/file").unwrap().statx(0).stx_mnt_id,
        world.lookup("/mnt").unwrap().mount_id()
    );
}

#[test]
fn dotdot_climbs_out_of_a_mount() {
    let world = mounted();
    assert_eq!(world.read_file("/mnt/../top").unwrap(), b"top");
    assert_eq!(world.read_file("/mnt/sub/../../top").unwrap(), b"top");
    world.chdir("/mnt").unwrap();
    assert_eq!(world.read_file("../top").unwrap(), b"top");
    assert_eq!(world.stat("..").unwrap().ino, world.stat("/").unwrap().ino);
}

#[test]
fn getcwd_names_paths_across_mounts() {
    let world = mounted();
    world.chdir("/mnt/sub").unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"/mnt/sub");
    world.chdir("/").unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"/");
    world.chdir("/mnt").unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"/mnt");
}

#[test]
fn cached_crossings_follow_the_mount_seen_here() {
    let world = mounted();
    world.mkdir("/alias").unwrap();
    bind(&world, "/", "/alias", false).unwrap();
    let open = |name: &[u8], resolve| {
        world
            .vfs
            .open_within(
                &world.caller(),
                AT_FDCWD,
                name,
                RDONLY,
                0,
                vfs::OpenChecks {
                    resolve,
                    regular: false,
                },
            )
            .map(drop)
    };
    for _ in 0..3 {
        assert_eq!(world.read_file("/mnt/sub/file").unwrap(), b"in the mount");
        assert_eq!(
            world.read_file("/alias/mnt/hidden").unwrap(),
            b"under the mount"
        );
        assert_eq!(world.stat("/alias/mnt/sub/file").err(), Some(Errno::ENOENT));
        assert_eq!(
            open(b"/mnt/sub/file", abi::resolve::RESOLVE_NO_XDEV),
            Err(Errno::EXDEV)
        );
    }
    let at = world.lookup("/mnt").unwrap();
    world.mounts.unmount(at, false).unwrap();
    assert_eq!(world.read_file("/mnt/hidden").unwrap(), b"under the mount");
    assert_eq!(open(b"/mnt/hidden", abi::resolve::RESOLVE_NO_XDEV), Ok(()));
}

#[test]
fn cached_crossings_check_search_on_the_mounted_root() {
    let world = mounted();
    let root = world.lookup("/mnt").unwrap();
    let reader = user(1000);
    let lookup = || {
        world
            .vfs
            .lookup(
                &world.as_user(&reader),
                AT_FDCWD,
                b"/mnt/sub/file",
                AtFlags::empty(),
            )
            .map(drop)
    };
    for perm in [0o755, 0o700, 0o755] {
        root.chmod(&world.cred, perm).unwrap();
        for _ in 0..3 {
            assert_eq!(
                lookup(),
                if perm == 0o700 {
                    Err(Errno::EACCES)
                } else {
                    Ok(())
                }
            );
        }
    }
}

#[test]
fn stacked_mounts_show_the_newest() {
    let world = mounted();
    let at = world.lookup("/mnt").unwrap();
    world
        .mounts
        .mount(&at, world.tmpfs(3), MountFlags::default())
        .unwrap();
    assert_eq!(world.stat("/mnt/sub").err(), Some(Errno::ENOENT));
    assert_eq!(world.stat("/mnt").unwrap().dev, Dev::new(0, 3).encode());
    assert_eq!(world.read_file("/mnt/../top").unwrap(), b"top");
}

#[test]
fn chroot_cannot_be_escaped_with_dotdot() {
    let world = World::new();
    world.mkdir("/jail").unwrap();
    world.mkdir("/jail/etc").unwrap();
    world.write_file("/jail/etc/passwd", b"inside");
    world.mkdir("/etc").unwrap();
    world.write_file("/etc/passwd", b"outside");
    world.symlink("/etc/passwd", "/jail/abs").unwrap();
    world
        .symlink("../../../etc/passwd", "/jail/etc/rel")
        .unwrap();

    let jail = world.lookup("/jail").unwrap();
    world.fs.chroot(&world.cred, jail).unwrap();
    world.chdir("/").unwrap();
    assert_eq!(world.read_file("/etc/passwd").unwrap(), b"inside");
    assert_eq!(world.read_file("../../etc/passwd").unwrap(), b"inside");
    assert_eq!(world.read_file("/../etc/passwd").unwrap(), b"inside");
    assert_eq!(world.read_file("/abs").unwrap(), b"inside");
    assert_eq!(world.read_file("/etc/rel").unwrap(), b"inside");
    assert_eq!(world.fs.getcwd().unwrap(), b"/");
    assert_eq!(world.stat("/..").unwrap().ino, world.stat("/").unwrap().ino);
}

#[test]
fn only_root_may_chroot() {
    let world = World::new();
    world.mkdir("/jail").unwrap();
    let jail = world.lookup("/jail").unwrap();
    assert_eq!(world.fs.chroot(&user(1000), jail), Err(Errno::EPERM));
}

#[test]
fn a_working_directory_outside_the_root_is_unreachable() {
    let world = World::new();
    world.mkdir("/jail").unwrap();
    world.mkdir("/out").unwrap();
    world.chdir("/out").unwrap();
    let jail = world.lookup("/jail").unwrap();
    world.fs.chroot(&world.cred, jail).unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"(unreachable)/out");
    let (out, root) = (world.fs.cwd(), world.fs.root());
    assert_eq!(out.name_from(&root), b"/out");
    assert_eq!(out.name_within(&root), None);
}

#[test]
fn renames_and_links_do_not_cross_mounts() {
    let world = mounted();
    assert_eq!(world.rename("/top", "/mnt/top", 0), Err(Errno::EXDEV));
    assert_eq!(world.rename("/mnt/sub/file", "/file", 0), Err(Errno::EXDEV));
    assert_eq!(world.link("/top", "/mnt/top"), Err(Errno::EXDEV));
    assert_eq!(world.read_file("/top").unwrap(), b"top");
}

#[test]
fn a_mountpoint_is_busy() {
    let world = mounted();
    assert_eq!(world.rmdir("/mnt"), Err(Errno::EBUSY));
    assert_eq!(world.rename("/mnt", "/elsewhere", 0), Err(Errno::EBUSY));
}

#[test]
fn an_open_file_names_its_path() {
    let world = mounted();
    let fd = world.open("/mnt/sub/file", RDONLY, 0).unwrap();
    let file = world.file(fd);
    let root = world.fs.root();
    assert_eq!(file.path().unwrap().name_from(&root), b"/mnt/sub/file");
    world.rename("/mnt/sub", "/mnt/moved", 0).unwrap();
    assert_eq!(file.path().unwrap().name_from(&root), b"/mnt/moved/file");
    assert!(!file.path().unwrap().is_unlinked());
    world.unlink("/mnt/moved/file").unwrap();
    assert!(file.path().unwrap().is_unlinked());
}

#[test]
fn getcwd_gives_no_name_that_no_call_would_take() {
    let world = World::new();
    let name = "n".repeat(204);
    for _ in 0..19 {
        world.mkdir(&name).unwrap();
        world.chdir(&name).unwrap();
    }
    world.mkdir(&name[..199]).unwrap();
    world.chdir(&name[..199]).unwrap();
    assert_eq!(world.fs.getcwd().unwrap().len(), 4095);
    world.mkdir("m").unwrap();
    world.chdir("m").unwrap();
    assert_eq!(world.fs.getcwd(), Err(Errno::ENAMETOOLONG));
}

#[test]
fn getcwd_follows_renames_and_fails_once_removed() {
    let world = World::new();
    world.mkdir("/a").unwrap();
    world.mkdir("/a/b").unwrap();
    world.chdir("/a/b").unwrap();
    world.rename("/a", "/c", 0).unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"/c/b");
    world.rmdir("/c/b").unwrap();
    assert_eq!(world.fs.getcwd(), Err(Errno::ENOENT));
    // Creating in a removed working directory fails.
    assert_eq!(
        world.open("new", CREAT | WRONLY, 0o644).err(),
        Some(Errno::ENOENT)
    );
    assert_eq!(world.read_file("../../a").err(), Some(Errno::ENOENT));
}

#[test]
fn forked_contexts_are_independent_and_shared_ones_are_not() {
    let world = World::new();
    world.mkdir("/a").unwrap();
    let child = FsContext::new(world.vfs.root());
    let forked = world.fs.fork();
    let a = world.lookup("/a").unwrap();
    forked.chdir(&world.cred, a).unwrap();
    forked.set_umask(0o077);
    assert_eq!(world.fs.getcwd().unwrap(), b"/");
    assert_eq!(world.fs.umask(), 0o022);
    assert_eq!(forked.getcwd().unwrap(), b"/a");
    assert_eq!(child.getcwd().unwrap(), b"/");

    let file = world.lookup("/").unwrap();
    world.write_file("/f", b"");
    let f = world.lookup("/f").unwrap();
    assert_eq!(forked.chdir(&world.cred, f), Err(Errno::ENOTDIR));
    assert!(forked.chdir(&world.cred, file).is_ok());
}

#[test]
fn mounting_needs_a_directory() {
    let world = World::new();
    world.write_file("/f", b"");
    let f = world.lookup("/f").unwrap();
    assert_eq!(
        world
            .mounts
            .mount(&f, world.tmpfs(2), MountFlags::default())
            .err(),
        Some(Errno::ENOTDIR)
    );
    let lstat = world
        .vfs
        .lookup(
            &world.caller(),
            AT_FDCWD,
            b"/f",
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .unwrap();
    assert!(!lstat.is_dir());
}

/// Binds `from` at `to` in `world`.
fn bind(world: &World, from: &str, to: &str, recursive: bool) -> vfs::Result<()> {
    let from = world.lookup(from)?;
    let to = world.lookup(to)?;
    world.mounts.bind(&from, &to, recursive)
}

#[test]
fn a_bind_mount_shows_a_directory_at_two_places() {
    let world = mounted();
    world.mkdir("/at").unwrap();
    bind(&world, "/mnt/sub", "/at", false).unwrap();
    assert_eq!(world.read_file("/at/file").unwrap(), b"in the mount");
    world.write_file("/at/new", b"through the bind");
    assert_eq!(
        world.read_file("/mnt/sub/new").unwrap(),
        b"through the bind"
    );
    assert_eq!(world.read_file("/at/../top").unwrap(), b"top");
    let at = world.lookup("/at").unwrap();
    assert_eq!(at.mounted_part(), b"/sub");
    assert_eq!(at.name_from(&world.fs.root()), b"/at");
    assert_eq!(at.parent_mount_id(), world.lookup("/").unwrap().mount_id());
    // A name crosses neither way, though both are one filesystem.
    assert_eq!(
        world.rename("/at/new", "/mnt/sub/newer", 0),
        Err(Errno::EXDEV)
    );
}

#[test]
fn a_bind_mount_outlives_the_mount_it_shows() {
    let world = mounted();
    world.mkdir("/at").unwrap();
    bind(&world, "/mnt/sub", "/at", false).unwrap();
    let mnt = world.lookup("/mnt").unwrap();
    world.mounts.unmount(mnt, false).unwrap();
    assert_eq!(world.stat("/mnt/sub").err(), Some(Errno::ENOENT));
    assert_eq!(world.read_file("/at/file").unwrap(), b"in the mount");
}

#[test]
fn a_read_only_bind_mount_leaves_its_source_alone() {
    let world = mounted();
    world.mkdir("/at").unwrap();
    bind(&world, "/mnt/sub", "/at", false).unwrap();
    let at = world.lookup("/at").unwrap();
    world
        .mounts
        .set_flags(&at, false, None, |_| MountFlags::RDONLY)
        .unwrap();
    assert_eq!(world.open("/at/file", WRONLY, 0).err(), Some(Errno::EROFS));
    assert_eq!(world.mkdir("/at/dir"), Err(Errno::EROFS));
    assert_eq!(world.unlink("/at/file"), Err(Errno::EROFS));
    assert!(world.open("/mnt/sub/file", WRONLY, 0).is_ok());
}

#[test]
fn binding_matches_files_with_files() {
    let world = mounted();
    assert_eq!(bind(&world, "/mnt/sub", "/top", false), Err(Errno::ENOTDIR));
    assert_eq!(bind(&world, "/top", "/mnt/sub", false), Err(Errno::ENOTDIR));
    bind(&world, "/mnt/sub/file", "/top", false).unwrap();
    assert_eq!(world.read_file("/top").unwrap(), b"in the mount");
    assert_eq!(world.unlink("/top"), Err(Errno::EBUSY));
    // The mount point is busy through every mount that shows it.
    world.mkdir("/all").unwrap();
    bind(&world, "/", "/all", false).unwrap();
    assert_eq!(world.read_file("/all/top").unwrap(), b"top");
    assert_eq!(world.unlink("/all/top"), Err(Errno::EBUSY));
}

#[test]
fn a_recursive_bind_copies_the_mounts_under_its_source() {
    let world = mounted();
    for name in ["/mnt/sub/deep", "/mnt/beside", "/at"] {
        world.mkdir(name).unwrap();
    }
    for (name, dev) in [("/mnt/sub/deep", 3), ("/mnt/beside", 4)] {
        let at = world.lookup(name).unwrap();
        world
            .mounts
            .mount(&at, world.tmpfs(dev), MountFlags::default())
            .unwrap();
    }
    let dev = |path: &str| world.stat(path).unwrap().dev;
    bind(&world, "/mnt/sub", "/at", false).unwrap();
    assert_eq!(dev("/at/deep"), dev("/mnt/sub"));
    let at = world.lookup("/at").unwrap();
    world.mounts.unmount(at, false).unwrap();

    let before = world.mounts.mount_roots().len();
    bind(&world, "/mnt/sub", "/at", true).unwrap();
    assert_eq!(dev("/at/deep"), dev("/mnt/sub/deep"));
    // `/mnt/beside` is not under the source.
    assert_eq!(world.mounts.mount_roots().len(), before + 2);
    let at = world.lookup("/at").unwrap();
    assert_eq!(
        world.lookup("/at/deep").unwrap().parent_mount_id(),
        at.mount_id()
    );
    world.mounts.unmount(at, true).unwrap();
    assert_eq!(world.mounts.mount_roots().len(), before);
    assert_eq!(dev("/mnt/sub/deep"), Dev::new(0, 3).encode());
}

#[test]
fn a_directory_moved_out_of_a_bind_mount_has_no_name_there() {
    let world = mounted();
    world.mkdir("/mnt/sub/walker").unwrap();
    world.mkdir("/at").unwrap();
    bind(&world, "/mnt/sub", "/at", false).unwrap();
    world.chdir("/at/walker").unwrap();
    world.rename("/mnt/sub/walker", "/mnt/walker", 0).unwrap();
    assert_eq!(world.fs.getcwd().unwrap(), b"(unreachable)/walker");
    // Nothing leads on from there to what the mount does not show.
    assert_eq!(world.stat("..").err(), Some(Errno::ENOENT));
    assert_eq!(world.stat("../..").err(), Some(Errno::ENOENT));
    assert_eq!(world.chdir(".."), Err(Errno::ENOENT));
    // The mount of the whole filesystem has it all.
    assert_eq!(
        world.read_file("/mnt/walker/../sub/file").unwrap(),
        b"in the mount"
    );
    world.rename("/mnt/walker", "/mnt/sub/walker", 0).unwrap();
    assert_eq!(world.read_file("../file").unwrap(), b"in the mount");
}

/// `/part/walker`, seen through a mount of `/part` alone at `/at`, and
/// `/other`, all in a filesystem at `/fs` that is new.
fn partly_shown(world: &World) {
    let at = world.lookup("/fs").unwrap();
    let flags = MountFlags::default();
    world.mounts.mount(&at, world.tmpfs(3), flags).unwrap();
    for name in ["/fs/part", "/fs/part/walker", "/fs/other"] {
        world.mkdir(name).unwrap();
    }
}

fn world_for_parts() -> World {
    let world = World::new();
    world.mkdir("/fs").unwrap();
    world.mkdir("/at").unwrap();
    world
}

#[test]
fn an_exchange_takes_a_directory_out_of_a_bind_mount() {
    let ends = ["/fs/part/walker", "/fs/other/dir"];
    for [old, new] in [ends, [ends[1], ends[0]]] {
        for other_is_file in [false, true] {
            let world = world_for_parts();
            partly_shown(&world);
            match other_is_file {
                true => world.write_file(ends[1], b""),
                false => world.mkdir(ends[1]).unwrap(),
            }
            bind(&world, "/fs/part", "/at", false).unwrap();
            world.chdir("/at/walker").unwrap();
            let inside = world.stat("..").unwrap().ino;
            assert_eq!(world.stat("/fs/part").unwrap().ino, inside);
            world.rename(old, new, vfs::RENAME_EXCHANGE).unwrap();
            assert_eq!(world.stat("..").err(), Some(Errno::ENOENT));
        }
    }
}

/// However deep the directories are that it moves from and to.
#[test]
fn a_directory_leaves_a_bind_mount_only_when_it_moves_out_of_it() {
    for (from, to) in (0..4).flat_map(|from| (0..4).map(move |to| (from, to))) {
        for target in ["part/to", "other"] {
            let world = world_for_parts();
            partly_shown(&world);
            let deep = |top: &str, depth| {
                let mut dir = format!("/fs/{top}");
                for _ in 0..depth {
                    dir.push_str("/d");
                    world.mkdir(&dir).unwrap();
                }
                dir
            };
            world.mkdir("/fs/part/to").unwrap();
            let (old, new) = (deep("part", from), deep(target, to));
            world.mkdir(&format!("{old}/dir")).unwrap();
            bind(&world, "/fs/part", "/at", false).unwrap();
            let at = old.replacen("/fs/part", "/at", 1);
            world.chdir(&format!("{at}/dir")).unwrap();
            let moved = world.rename(&format!("{old}/dir"), &format!("{new}/dir"), 0);
            moved.unwrap();
            let above = world.stat("..").map(|above| above.ino);
            let expected = match target {
                "other" => Err(Errno::ENOENT),
                _ => Ok(world.stat(&new).unwrap().ino),
            };
            assert_eq!(above, expected, "{old} to {new}");
        }
    }
}

/// Moves `walker` out of the part while others do `look`, which returns what
/// `..` is in it through the mount of the part, or `None` once it is gone.
fn look_while_it_moves(look: impl Fn(&World) -> Option<u64> + Sync, is_bound: bool) {
    let world = world_for_parts();
    for _ in 0..2000 {
        partly_shown(&world);
        let inside = world.stat("/fs/part").unwrap().ino;
        if is_bound {
            bind(&world, "/fs/part", "/at", false).unwrap();
            world.chdir("/at/walker").unwrap();
        }
        let start = Barrier::new(2);
        thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                let moved = world.rename("/fs/part/walker", "/fs/other/walker", 0);
                moved.unwrap();
            });
            start.wait();
            while let Some(above) = look(&world) {
                assert_eq!(above, inside, "`..` leads out of the mount");
            }
        });
        world.chdir("/").unwrap();
        for place in ["/at", "/fs"] {
            let at = world.lookup(place).unwrap();
            world.mounts.unmount(at, true).unwrap();
        }
    }
}

#[test]
fn a_walk_up_beside_a_move_stays_in_the_bind_mount() {
    look_while_it_moves(|world| world.stat("..").ok().map(|above| above.ino), true);
}

#[test]
fn a_bind_mount_beside_a_move_does_not_lead_out() {
    let look = |world: &World| {
        let at = world.lookup("/at").unwrap();
        if at.is_mount_root() {
            world.mounts.unmount(at, true).unwrap();
        }
        bind(world, "/fs/part", "/at", false).unwrap();
        world.chdir("/at/walker").ok()?;
        world.stat("..").ok().map(|above| above.ino)
    };
    look_while_it_moves(look, false);
}

/// The way up from a mount on a directory that moved goes through that.
#[test]
fn a_mount_on_a_directory_that_moved_out_leads_nowhere_either() {
    let world = mounted();
    for path in ["/mnt/sub/walker", "/mnt/sub/walker/deep", "/at"] {
        world.mkdir(path).unwrap();
    }
    bind(&world, "/mnt/sub", "/at", false).unwrap();
    let place = world.lookup("/at/walker/deep").unwrap();
    world
        .mounts
        .mount(&place, world.tmpfs(9), MountFlags::default())
        .unwrap();
    world.chdir("/at/walker/deep").unwrap();
    assert_eq!(world.read_file("../../file").unwrap(), b"in the mount");
    world.rename("/mnt/sub/walker", "/mnt/walker", 0).unwrap();
    assert_eq!(world.stat("..").err(), Some(Errno::ENOENT));
    assert_eq!(world.vfs.parent_of(&place).err(), Some(Errno::ENOENT));
}

#[test]
fn mounts_are_shown_from_any_of_them_on() {
    let world = World::new();
    world.mkdir("/place").unwrap();
    for _ in 0..300 {
        let (at, fs) = (world.lookup("/place").unwrap(), world.tmpfs(2));
        world.mounts.mount(&at, fs, MountFlags::default()).unwrap();
    }
    let from = |first: u64, most: usize| {
        let mut ids = Vec::new();
        world.mounts.visit_roots_from(first, |at| {
            ids.push(at.mount_id());
            ids.len() < most
        });
        ids
    };
    let all = from(0, usize::MAX);
    assert!(all.len() > 300 && all.is_sorted());
    assert_eq!(from(all[7], usize::MAX), all[7..]);
    assert_eq!(from(all[7] + 1, 200), all[8..208]);
    assert_eq!(from(all[all.len() - 1] + 1, usize::MAX), []);

    let back_from = |last: u64, most: usize| {
        let mut ids = Vec::new();
        world.mounts.visit_roots_back_from(last, |at| {
            ids.push(at.mount_id());
            ids.len() < most
        });
        ids.reverse();
        ids
    };
    assert_eq!(back_from(u64::MAX, usize::MAX), all);
    assert_eq!(back_from(all[250], 200), all[51..=250]);
    assert_eq!(back_from(all[0] - 1, usize::MAX), []);

    // One that goes meanwhile hides no other.
    let mut ids = Vec::new();
    world.mounts.visit_roots(|at| {
        if ids.is_empty() {
            let top = world.lookup("/place").unwrap();
            world.mounts.unmount(top, false).unwrap();
        }
        ids.push(at.mount_id());
    });
    assert_eq!(ids, all[..all.len() - 1]);
}

#[test]
fn a_mount_is_found_by_its_id_wherever_it_moves() {
    let world = World::new();
    world.mkdir("/place").unwrap();
    for (minor, dir) in [(2, "/older"), (3, "/newer")] {
        world.mkdir(dir).unwrap();
        let (at, fs) = (world.lookup(dir).unwrap(), world.tmpfs(minor));
        world.mounts.mount(&at, fs, MountFlags::default()).unwrap();
    }
    let ids = || {
        let mut ids = Vec::new();
        world.mounts.visit_roots(|at| ids.push(at.mount_id()));
        ids
    };
    let found = |id| world.mounts.listed_root(id).map(|at| at.mount_id());
    let (older, place) = (world.lookup("/older"), world.lookup("/place"));
    let (older, before) = (older.unwrap(), ids());
    assert!(before.is_sorted());
    world.mounts.move_mount(&older, &place.unwrap()).unwrap();
    assert_eq!(ids(), before);
    assert!(before.iter().all(|&id| found(id) == Some(id)));
    let id = older.mount_id();
    world.mounts.unmount(older, false).unwrap();
    assert_eq!(found(id), None);
    assert_eq!(ids().len(), before.len() - 1);
}
