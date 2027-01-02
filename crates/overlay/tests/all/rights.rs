//! What an overlay does to its upper and work directories is up to whoever
//! mounted it: a change that they could not make themselves fails and changes
//! nothing.

use crate::common;

use std::sync::Arc;

use abi::OpenFlags;
use common::{at, mkdirs, mount, overlay, setxattr, survey, unmount, write_at, World};
use cred::{IdKind, NsKind};
use vfs::{Cred, Errno, FileSystem, MountFlags};

const LAYERS: &str = "lowerdir=/l,upperdir=/u,workdir=/w,userxattr";

/// A lower layer and a work directory of user 5, and an upper layer of
/// root's.
fn world() -> World {
    let world = World::new();
    mkdirs(&world, &["/l", "/l/sub", "/u", "/w", "/m"]);
    world.write_file("/l/file", b"lower");
    world.write_file("/l/sub/file", b"lower");
    for path in ["/l", "/l/sub", "/l/file", "/l/sub/file", "/w"] {
        give(&world, path, 5);
    }
    world
}

fn give(world: &World, path: &str, owner: u32) {
    let file = at(world, path);
    file.chown(&world.cred, Some(owner), Some(owner)).unwrap();
}

fn chmod(world: &World, path: &str, mode: u32) {
    at(world, path).chmod(&world.cred, mode).unwrap();
}

/// Runs `act` as user `id`, who has no capability.
fn as_user<T>(world: &mut World, id: u32, act: impl FnOnce(&World) -> T) -> T {
    let before = std::mem::replace(&mut world.cred, Arc::new(Cred::user(id, id)));
    let done = act(world);
    world.cred = before;
    done
}

fn create(world: &World, path: &str) -> Result<(), Errno> {
    let flags = OpenFlags::O_WRONLY | OpenFlags::O_CREAT;
    let fd = world.open(path, flags, 0o644)?;
    world.files.close(fd).map(drop)
}

#[test]
fn nothing_is_copied_to_an_upper_layer_of_others() {
    let mut world = world();
    for options in ["", ",nooverride_creds"] {
        let before = survey(&world, "/u");
        as_user(&mut world, 5, |world| {
            mount(world, "/m", &format!("{LAYERS}{options}")).unwrap();
            assert_eq!(world.read_file("/m/file").unwrap(), b"lower");
            for path in ["/m/file", "/m/sub/file"] {
                assert_eq!(write_at(world, path, b"x", 0), Err(Errno::EACCES));
                let file = at(world, path);
                assert_eq!(file.chmod(&world.cred, 0o600), Err(Errno::EACCES));
            }
            let moved = world.rename("/m/sub/file", "/m/sub/other", 0);
            assert_eq!(moved, Err(Errno::EACCES));
            assert_eq!(world.unlink("/m/sub/file"), Err(Errno::EACCES));
            assert_eq!(create(world, "/m/sub/new"), Err(Errno::EACCES));
            assert_eq!(world.read_file("/m/sub/file").unwrap(), b"lower");
        });
        unmount(&world, "/m");
        assert_eq!(survey(&world, "/u"), before, "{options}");
    }
}

/// The sticky bit of an upper directory keeps what others have in it from
/// the mounter too, whoever the caller is.
#[test]
fn a_sticky_directory_keeps_what_others_have_in_it() {
    let mut world = world();
    chmod(&world, "/u", 0o1777);
    world.write_file("/u/theirs", b"theirs");
    give(&world, "/u/theirs", 7);
    as_user(&mut world, 5, |world| mount(world, "/m", LAYERS).unwrap());
    let before = survey(&world, "/u");
    as_user(&mut world, 7, |world| {
        assert_eq!(world.unlink("/m/theirs"), Err(Errno::EPERM));
        assert_eq!(world.rename("/m/theirs", "/m/other", 0), Err(Errno::EPERM));
    });
    assert_eq!(survey(&world, "/u"), before);
}

#[test]
fn a_work_directory_of_others_is_left_alone() {
    for (mode, sticky_too) in [(0o755, false), (0o1777, true)] {
        let mut world = world();
        give(&world, "/u", 5);
        mkdirs(&world, &["/bob", "/bob/work", "/bob/work/deep"]);
        world.write_file("/bob/work/deep/text", b"text");
        world.write_file("/bob/work/text", b"text");
        if sticky_too {
            // Whoever may write to it still may not remove what is there.
            chmod(&world, "/bob/work", 0o777);
        }
        chmod(&world, "/bob", mode);
        let before = survey(&world, "/bob");
        as_user(&mut world, 5, |world| {
            let options = "lowerdir=/l,upperdir=/u,workdir=/bob,userxattr";
            let overlay = mount(world, "/m", options).unwrap();
            assert!(overlay.read_only());
            assert_eq!(world.read_file("/m/file").unwrap(), b"lower");
            assert_eq!(write_at(world, "/m/file", b"x", 0), Err(Errno::EROFS));
        });
        assert_eq!(survey(&world, "/bob"), before, "{mode:o}");
    }
}

#[test]
fn an_index_of_others_is_left_alone() {
    let mut world = world();
    give(&world, "/u", 5);
    mkdirs(&world, &["/w/index"]);
    world.write_file("/w/index/text", b"text");
    let before = survey(&world, "/w/index");
    as_user(&mut world, 5, |world| {
        let refused = overlay(world, &format!("{LAYERS},index=on"));
        assert_eq!(refused.err(), Some(Errno::EACCES));
    });
    assert_eq!(survey(&world, "/w/index"), before);
}

#[test]
fn an_upper_layer_of_others_gets_no_attributes() {
    let mut world = world();
    let options = format!("{LAYERS},uuid=on");
    as_user(&mut world, 5, |world| {
        overlay(world, &options).unwrap();
        let index = overlay(world, &format!("{options},index=on"));
        assert_eq!(index.err(), Some(Errno::EACCES));
    });
    assert_eq!(at(&world, "/u").inode().listxattr().unwrap(), b"");
}

/// The rights a mounter lacks can be those of a user namespace, whose
/// capabilities count for the files it has names for and no others.
#[test]
fn capabilities_count_for_the_files_of_their_namespace() {
    let mut world = world();
    let cred = Cred::user(5, 5).enter_new_user_ns(100).unwrap();
    for kind in [IdKind::User, IdKind::Group] {
        let root = Cred::root();
        let set = cred.user_ns.set_map(kind, b"0 5 1", &root, &root);
        set.unwrap();
    }
    let before = std::mem::replace(&mut world.cred, Arc::new(cred));
    let mounted = mount(&world, "/m", LAYERS);
    world.cred = before;
    mounted.unwrap();
    as_user(&mut world, 5, |world| {
        assert_eq!(write_at(world, "/m/file", b"x", 0), Err(Errno::EACCES));
    });
    assert!(survey(&world, "/u").is_empty());
}

#[test]
fn a_mounter_with_the_rights_changes_what_the_caller_may() {
    let mut world = world();
    give(&world, "/u", 5);
    as_user(&mut world, 5, |world| {
        mount(world, "/m", LAYERS).unwrap();
        write_at(world, "/m/sub/file", b"LOWER", 0).unwrap();
        setxattr(world, "/m/file", "user.x", b"1").unwrap();
        world.rename("/m/file", "/m/sub/moved", 0).unwrap();
        world.unlink("/m/sub/file").unwrap();
        create(world, "/m/sub/file").unwrap();
        unmount(world, "/m");
        // What is left in the work directory is theirs to clean.
        mount(world, "/m", LAYERS).unwrap();
        assert_eq!(world.read_file("/m/sub/moved").unwrap(), b"lower");
    });
}

/// A mount that came from a more privileged namespace keeps what it covers
/// from those of a lesser one, in a layer too.
#[test]
fn no_layer_shows_what_a_mount_covers_for_good() {
    let mut world = World::new();
    mkdirs(&world, &["/hidden", "/open", "/e", "/u", "/w"]);
    world.write_file("/hidden/text", b"text");
    let place = world.lookup("/hidden").unwrap();
    let cover = world.tmpfs(9);
    let flags = vfs::MountFlags::default();
    world.mounts.mount(&place, cover, flags).unwrap();
    let owner = Cred::root().enter_new_user_ns(100).unwrap().user_ns;
    let counted = owner.count(NsKind::Mount, 0).unwrap();
    let copy = world.mounts.copy(owner, 2, counted, &world.fs);
    world.mounts = copy.unwrap();
    for options in [
        "lowerdir=/:/e",
        "lowerdir=/e:/",
        "lowerdir=/open:/e::/",
        "lowerdir=/open,upperdir=/,workdir=/w",
    ] {
        let refused = overlay(&world, options);
        assert_eq!(refused.err(), Some(Errno::EINVAL), "{options}");
    }
    overlay(&world, "lowerdir=/open:/e").unwrap();
    overlay(&world, "lowerdir=/hidden:/e").unwrap();
}

/// The answer to whether the access time is to move is the upper file's, also
/// when there was none yet as the file was read.
#[test]
fn a_file_is_copied_up_between_a_read_and_its_access_time() {
    let world = World::new();
    mkdirs(&world, &["/l", "/u", "/w", "/m"]);
    world.write_file("/l/file", b"lower");
    let overlay = overlay(&world, LAYERS).unwrap();
    let place = world.lookup("/m").unwrap();
    let relatime = MountFlags::RELATIME;
    world.mounts.mount(&place, overlay, relatime).unwrap();
    let below = at(&world, "/l/file").stat().atime;
    let fd = world.open("/m/file", OpenFlags::O_RDONLY, 0).unwrap();
    let file = world.file(fd);
    let read = || file.pread(&mut [0; 4], 0).unwrap();

    world.clock.advance(10);
    file.accessed(read());
    assert_eq!(at(&world, "/m/file").stat().atime, below);
    let count = read();
    chmod(&world, "/m/file", 0o600);
    world.clock.advance(10);
    file.accessed(count);
    let moved = at(&world, "/m/file").stat().atime;
    assert_eq!(moved.tv_sec, below.tv_sec + 20);
    world.clock.advance(10);
    file.accessed(read());
    assert_eq!(at(&world, "/m/file").stat().atime, moved);
    assert_eq!(at(&world, "/l/file").stat().atime, below);
}
