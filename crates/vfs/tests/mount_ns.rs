//! Mount namespaces: what a copy has, and how mounts pass between mounts
//! that share them.

#[path = "all/common/mod.rs"]
mod common;

use std::alloc;
use std::cell::Cell;
use std::hint;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, Weak};
use std::thread;
use std::time::Duration;

use abi::{AtFlags, AT_FDCWD};
use common::*;
use cred::{NsKind, UserNs};
use vfs::{
    tmpfs::Tmpfs, Caller, Dev, Errno, FileSystem, FileType, FsContext, Inode, Metadata, MountFlags,
    MountNs, NameLock, Path, Propagation, Result, SetAttr, Vfs,
};

/// A process in a mount namespace.
struct Seat<'a> {
    world: &'a World,
    mounts: Arc<MountNs>,
    fs: FsContext,
}

impl<'a> Seat<'a> {
    fn first(world: &'a World) -> Seat<'a> {
        Seat {
            world,
            mounts: world.mounts.clone(),
            fs: FsContext::new(world.vfs.root()),
        }
    }

    /// The process after `unshare`, with `owner` to own what it gets.
    fn unshare(&self, owner: UserNs) -> Seat<'a> {
        let fs = self.fs.fork();
        let counted = owner.count(NsKind::Mount, 0).unwrap();
        let mounts = self.mounts.copy(owner, 2, counted, &fs).unwrap();
        Seat {
            world: self.world,
            mounts,
            fs,
        }
    }

    fn at(&self, path: &str) -> Path {
        let caller = Caller {
            fs: &self.fs,
            ..self.world.caller()
        };
        let path = path.as_bytes();
        let found = self
            .world
            .vfs
            .lookup(&caller, AT_FDCWD, path, AtFlags::empty());
        found.unwrap()
    }

    /// The minor number of the filesystem at `path`, which says which one
    /// is mounted there.
    fn shows(&self, path: &str) -> u32 {
        self.at(path).statx(0).stx_dev_minor
    }

    fn mount(&self, path: &str, minor: u32) -> Result<()> {
        let tmpfs = self.world.tmpfs(minor);
        for name in ["a", "b", "sub"] {
            let root = Vfs::detached(tmpfs.clone());
            let node = vfs::NewNode {
                kind: vfs::NodeKind::Directory,
                perm: 0o755,
                uid: 0,
                gid: 0,
                acls: vfs::Acls::default(),
            };
            root.inode().create(name.as_bytes(), node).unwrap();
        }
        self.mounts
            .mount(&self.at(path), tmpfs, MountFlags::default())
    }

    fn bind(&self, from: &str, to: &str) -> Result<()> {
        self.mounts.bind(&self.at(from), &self.at(to), true)
    }

    fn unmount(&self, path: &str) -> Result<()> {
        self.mounts.unmount(self.at(path), true)
    }

    fn set(&self, path: &str, to: Propagation) {
        self.mounts
            .set_propagation(&self.at(path), to, true)
            .unwrap();
    }

    fn groups(&self, path: &str) -> (Option<u32>, Option<u32>) {
        let groups = self.at(path).peer_groups(&self.fs.root());
        (groups.shared, groups.master)
    }
}

/// A root with the directories the tests mount on.
fn world() -> World {
    let world = World::new();
    for name in ["/a", "/b", "/c", "/sub"] {
        world.mkdir(name).unwrap();
    }
    world
}

/// A user namespace that root made.
fn lesser() -> UserNs {
    cred::Cred::root().enter_new_user_ns(9).unwrap().user_ns
}

#[test]
fn a_private_copy_goes_its_own_way() {
    let world = world();
    let first = Seat::first(&world);
    first.mount("/a", 2).unwrap();
    first.fs.chdir(&world.cred, first.at("/a/sub")).unwrap();
    let second = first.unshare(UserNs::INITIAL);
    assert_eq!(second.shows("/a"), 2);
    assert_ne!(second.at("/a").mount_id(), first.at("/a").mount_id());
    // The working directory went over to the copy.
    assert_eq!(second.at(".").mount_id(), second.at("/a").mount_id());
    assert_eq!(second.fs.getcwd().unwrap(), b"/a/sub");

    second.mount("/b", 3).unwrap();
    first.mount("/c", 4).unwrap();
    assert_eq!((first.shows("/b"), second.shows("/c")), (1, 1));
    first.unmount("/a").unwrap();
    assert_eq!(second.shows("/a"), 2);
    // Each changes its own tree only.
    let theirs = second.at("/b");
    assert_eq!(
        first.mounts.unmount(theirs.clone(), true),
        Err(Errno::EINVAL)
    );
    let here = first.at("/b");
    assert_eq!(first.mounts.bind(&theirs, &here, true), Err(Errno::EINVAL));
    assert_eq!(first.mounts.move_mount(&theirs, &here), Err(Errno::EINVAL));
}

#[test]
fn shared_mounts_pass_both_ways_and_slaves_one_way() {
    let world = world();
    let first = Seat::first(&world);
    first.set("/", Propagation::Shared);
    let peer = first.unshare(UserNs::INITIAL);
    let slave = first.unshare(UserNs::INITIAL);
    slave.set("/", Propagation::Slave);
    let group = first.groups("/").0;
    assert_eq!(peer.groups("/"), (group, None));
    assert_eq!(slave.groups("/"), (None, group));

    peer.mount("/a", 2).unwrap();
    assert_eq!((first.shows("/a"), slave.shows("/a")), (2, 2));
    assert_eq!(first.groups("/a"), peer.groups("/a"));
    assert_eq!(slave.groups("/a"), (None, peer.groups("/a").0));
    slave.mount("/b", 3).unwrap();
    assert_eq!((first.shows("/b"), peer.shows("/b")), (1, 1));
    // What goes from one goes from those that hear of it.
    first.unmount("/a").unwrap();
    assert_eq!((peer.shows("/a"), slave.shows("/a")), (1, 1));
    // A private one hears nothing.
    slave.set("/", Propagation::Private);
    first.mount("/a", 4).unwrap();
    assert_eq!((peer.shows("/a"), slave.shows("/a")), (4, 1));
}

#[test]
fn a_shared_slave_passes_on_what_it_hears() {
    let world = world();
    let first = Seat::first(&world);
    first.set("/", Propagation::Shared);
    let middle = first.unshare(UserNs::INITIAL);
    middle.set("/", Propagation::Slave);
    middle.set("/", Propagation::Shared);
    let last = middle.unshare(UserNs::INITIAL);
    let below = middle.unshare(UserNs::INITIAL);
    below.set("/", Propagation::Slave);
    first.mount("/a", 2).unwrap();
    for seat in [&middle, &last, &below] {
        assert_eq!(seat.shows("/a"), 2);
    }
    assert_eq!(middle.groups("/a"), last.groups("/a"));
    assert_eq!(middle.groups("/a").1, first.groups("/a").0);
    assert_eq!(below.groups("/a"), (None, middle.groups("/a").0));
    last.mount("/b", 3).unwrap();
    assert_eq!(
        (first.shows("/b"), middle.shows("/b"), below.shows("/b")),
        (1, 3, 3)
    );
}

#[test]
fn a_group_left_by_all_hands_its_slaves_to_its_master() {
    let world = world();
    let first = Seat::first(&world);
    first.set("/", Propagation::Shared);
    let middle = first.unshare(UserNs::INITIAL);
    middle.set("/", Propagation::Slave);
    middle.set("/", Propagation::Shared);
    let last = middle.unshare(UserNs::INITIAL);
    last.set("/", Propagation::Slave);
    drop(middle);
    assert_eq!(last.groups("/"), (None, first.groups("/").0));
    first.mount("/a", 2).unwrap();
    assert_eq!(last.shows("/a"), 2);
    first.set("/", Propagation::Private);
    assert_eq!(last.groups("/"), (None, None));
}

#[test]
fn a_mount_passes_only_to_mounts_that_show_its_place() {
    let world = world();
    let first = Seat::first(&world);
    first.mount("/a", 2).unwrap();
    first.set("/a", Propagation::Shared);
    first.bind("/a/sub", "/b").unwrap();
    first.mount("/a/a", 3).unwrap();
    assert_eq!(first.shows("/b"), 2);
    first.bind("/a", "/c").unwrap();
    assert_eq!(first.shows("/c/a"), 3);
    first.mount("/c/b", 4).unwrap();
    assert_eq!(first.shows("/a/b"), 4);
    first.unmount("/a/b").unwrap();
    assert_eq!(first.shows("/c/b"), 2);
}

#[test]
fn what_passes_to_a_covered_place_comes_under_the_cover() {
    let world = world();
    let first = Seat::first(&world);
    first.set("/", Propagation::Shared);
    let slave = first.unshare(UserNs::INITIAL);
    slave.set("/", Propagation::Slave);
    slave.mount("/a", 2).unwrap();
    first.mount("/a", 3).unwrap();
    assert_eq!(slave.shows("/a"), 2);
    assert_eq!(slave.mounts.mount_roots().len(), 4);
    // Its going leaves the cover where it was.
    first.unmount("/a").unwrap();
    assert_eq!(slave.shows("/a"), 2);
    assert_eq!(slave.mounts.mount_roots().len(), 3);
    slave.unmount("/a").unwrap();
    assert_eq!(slave.shows("/a"), 1);
}

#[test]
fn an_unmount_spares_an_echo_with_a_mount_of_its_own() {
    let world = world();
    let first = Seat::first(&world);
    first.set("/", Propagation::Shared);
    let slave = first.unshare(UserNs::INITIAL);
    slave.set("/", Propagation::Slave);
    first.mount("/a", 2).unwrap();
    slave.mount("/a/sub", 3).unwrap();
    first.unmount("/a").unwrap();
    assert_eq!((slave.shows("/a"), slave.shows("/a/sub")), (2, 3));
}

#[test]
fn unbindable_mounts_stay_out_of_binds_and_shared_places() {
    let world = world();
    let first = Seat::first(&world);
    first.mount("/a", 2).unwrap();
    first.mount("/a/sub", 3).unwrap();
    first.set("/a/sub", Propagation::Unbindable);
    assert_eq!(first.bind("/a/sub", "/b"), Err(Errno::EINVAL));
    first.bind("/a", "/b").unwrap();
    assert_eq!(first.shows("/b/sub"), 2);
    // A namespace's copy has them all the same.
    let second = first.unshare(UserNs::INITIAL);
    assert_eq!(second.shows("/a/sub"), 3);
    assert!(
        second
            .at("/a/sub")
            .peer_groups(&second.fs.root())
            .unbindable
    );

    first.mount("/c", 4).unwrap();
    first.set("/c", Propagation::Shared);
    let moved = first.mounts.move_mount(&first.at("/a"), &first.at("/c/a"));
    assert_eq!(moved, Err(Errno::EINVAL));
}

#[test]
fn a_mount_moves_to_a_shared_place_and_not_from_one() {
    let world = world();
    let first = Seat::first(&world);
    let second = first.unshare(UserNs::INITIAL);
    second.mount("/a", 2).unwrap();
    second.mount("/b", 3).unwrap();
    second.set("/b", Propagation::Shared);
    let third = second.unshare(UserNs::INITIAL);
    let moved = |from: &str, to: &str| second.mounts.move_mount(&second.at(from), &second.at(to));
    moved("/a", "/b/sub").unwrap();
    assert_eq!((second.shows("/a"), second.shows("/b/sub")), (1, 2));
    assert_eq!(third.shows("/b/sub"), 2);
    assert_eq!(second.groups("/b/sub"), third.groups("/b/sub"));
    assert_eq!(moved("/b/sub", "/a"), Err(Errno::EINVAL));
    assert_eq!(moved("/b", "/b/a"), Err(Errno::ELOOP));
    moved("/b", "/a").unwrap();
    assert_eq!((second.shows("/a"), second.shows("/a/sub")), (3, 2));
}

#[test]
fn a_lesser_namespace_keeps_what_its_mounts_cover_and_forbid() {
    let world = world();
    let first = Seat::first(&world);
    first.set("/", Propagation::Shared);
    first.mount("/a", 2).unwrap();
    first.mount("/a/sub", 3).unwrap();
    let only_read = |_| MountFlags::RDONLY | MountFlags::RELATIME;
    first
        .mounts
        .set_flags(&first.at("/a"), false, None, only_read)
        .unwrap();

    let lesser = first.unshare(lesser());
    let mounts = &lesser.mounts;
    assert_eq!(lesser.groups("/a"), (None, first.groups("/a").0));
    assert_eq!(lesser.unmount("/a"), Err(Errno::EINVAL));
    assert_eq!(lesser.unmount("/a/sub"), Err(Errno::EINVAL));
    let (a, b) = (lesser.at("/a"), lesser.at("/b"));
    assert_eq!(mounts.move_mount(&a, &b), Err(Errno::EINVAL));
    // Alone it would show what is under `/a/sub`.
    assert_eq!(mounts.bind(&a, &b, false), Err(Errno::EINVAL));
    mounts.bind(&a, &b, true).unwrap();
    assert_eq!(lesser.unmount("/b/sub"), Err(Errno::EINVAL));
    // It may forbid more and allow nothing.
    let set = |path: &str, flags| mounts.set_flags(&lesser.at(path), false, None, |_| flags);
    let relatime = MountFlags::RELATIME;
    for path in ["/a", "/b"] {
        assert_eq!(set(path, relatime), Err(Errno::EPERM));
        assert_eq!(
            set(path, MountFlags::RDONLY | MountFlags::NOATIME),
            Err(Errno::EPERM)
        );
        assert_eq!(
            set(path, MountFlags::RDONLY | MountFlags::NODEV | relatime),
            Ok(())
        );
    }
    // What it mounted or bound itself goes, with all that is on it.
    lesser.unmount("/b").unwrap();
    lesser.mount("/b", 4).unwrap();
    lesser.unmount("/b").unwrap();

    // What comes later is as locked, but for its top.
    first.mount("/c", 5).unwrap();
    assert_eq!(lesser.shows("/c"), 5);
    lesser.unmount("/c").unwrap();
    assert_eq!(first.shows("/c"), 5);
}

/// A recursive bind leaves unbindable mounts out, which may not uncover what
/// one that must stay covers.
#[test]
fn a_bind_does_not_leave_out_a_mount_that_must_stay() {
    let world = world();
    let first = Seat::first(&world);
    first.mount("/a", 2).unwrap();
    first.mount("/a/sub", 3).unwrap();
    first.mount("/a/sub/sub", 4).unwrap();
    let lesser = first.unshare(lesser());
    for (path, bound) in [("/a/sub/sub", "/a/sub"), ("/a/sub", "/a")] {
        lesser.set(path, Propagation::Unbindable);
        let before = lesser.mounts.mount_roots().len();
        for from in ["/", "/a", bound] {
            assert_eq!(lesser.bind(from, "/c"), Err(Errno::EPERM), "{from}");
        }
        let apart = lesser.mounts.copy_apart(&lesser.at("/a"), true);
        assert_eq!(apart.err(), Some(Errno::EPERM));
        assert_eq!(lesser.mounts.mount_roots().len(), before);
        // What does not show the place is free to go.
        lesser.bind("/a/b", "/c").unwrap();
        lesser.unmount("/c").unwrap();
    }
    // One of its own is left out as it is for everyone.
    lesser.mount("/b", 5).unwrap();
    lesser.mount("/b/sub", 6).unwrap();
    lesser.set("/b/sub", Propagation::Unbindable);
    lesser.bind("/b", "/c").unwrap();
    assert_eq!(lesser.shows("/c/sub"), 5);
}

#[test]
fn a_layer_shows_nothing_that_its_place_does_not() {
    let world = world();
    let first = Seat::first(&world);
    first.mount("/a", 2).unwrap();
    first.mount("/a/sub", 3).unwrap();
    let lesser = first.unshare(lesser());
    let layer = |seat: &Seat, path: &Path| {
        let layer = seat.mounts.layer(path, &world.cred)?;
        Ok(layer.statx(0).stx_dev_minor)
    };
    // The mount on `/a/sub` covers what it is on for good.
    for path in ["/", "/a"] {
        let place = lesser.at(path);
        assert_eq!(layer(&lesser, &place), Err(Errno::EINVAL), "{path}");
    }
    assert_eq!(layer(&lesser, &lesser.at("/a/b")), Ok(2));
    assert_eq!(layer(&lesser, &lesser.at("/a/sub")), Ok(3));
    assert_eq!(layer(&first, &first.at("/a")), Ok(2));

    // It has to be a mount that the process has.
    assert_eq!(layer(&lesser, &first.at("/a/b")), Err(Errno::EINVAL));
    first.set("/a/sub", Propagation::Unbindable);
    assert_eq!(layer(&first, &first.at("/a/sub")), Err(Errno::EINVAL));

    // Of a tree that a descriptor holds only the first one is.
    first.set("/a/sub", Propagation::Private);
    let (root, tree) = first.mounts.copy_apart(&first.at("/a"), true).unwrap();
    assert_eq!(layer(&first, &root), Ok(2));
    let roots = tree.mount_roots();
    assert_eq!(layer(&first, &roots[1]), Err(Errno::EINVAL));
    let user = user(5);
    let refused = first.mounts.layer(&root, &user);
    assert_eq!(refused.err(), Some(Errno::EPERM));
    drop(tree);
    assert_eq!(layer(&first, &root), Err(Errno::EINVAL));
}

#[test]
fn what_is_covered_stays_so_out_of_the_tree() {
    let world = world();
    let first = Seat::first(&world);
    first.mount("/a", 2).unwrap();
    first.mount("/a/sub", 3).unwrap();
    let lesser = first.unshare(lesser());
    lesser
        .mounts
        .bind(&lesser.at("/a"), &lesser.at("/b"), true)
        .unwrap();
    lesser.fs.chdir(&world.cred, lesser.at("/b")).unwrap();
    lesser.unmount("/b").unwrap();
    assert_eq!(lesser.shows("sub"), 3);
    assert_eq!(lesser.shows("sub/.."), 3);
}

#[test]
fn pivot_root_swaps_the_root_with_a_mount() {
    let world = world();
    let first = Seat::first(&world);
    let seat = first.unshare(UserNs::INITIAL);
    let pivot = |new: &str, old: &str| {
        let (root, new, old) = (seat.fs.root(), seat.at(new), seat.at(old));
        seat.mounts.pivot_root(&root, &new, &old)?;
        seat.fs.replace(&root, &new);
        Ok(())
    };
    seat.mount("/a", 2).unwrap();
    seat.fs.enter(seat.at("/a"));
    seat.mount("/a", 3).unwrap();
    assert_eq!(pivot("/b", "/b"), Err(Errno::EBUSY));
    assert_eq!(pivot("/a", "/b"), Err(Errno::EBUSY));
    assert_eq!(pivot("/a/sub", "/a/a"), Err(Errno::EINVAL));
    seat.mount("/b", 4).unwrap();
    assert_eq!(pivot("/a", "/b"), Err(Errno::EINVAL));
    seat.set("/", Propagation::Shared);
    assert_eq!(pivot("/a", "/a/sub"), Err(Errno::EINVAL));
    seat.set("/", Propagation::Private);
    pivot("/a", "/a/sub").unwrap();
    assert_eq!((seat.shows("/"), seat.shows("/sub")), (3, 2));
    assert_eq!(seat.shows("/sub/b"), 4);
    assert_eq!(seat.fs.getcwd().unwrap(), b"/");
    seat.unmount("/sub").unwrap();
    assert_eq!(seat.shows("/sub"), 3);

    // The old root over the new one, as container runtimes do it.
    seat.mount("/b", 5).unwrap();
    seat.fs.chdir(&world.cred, seat.at("/b")).unwrap();
    pivot(".", ".").unwrap();
    assert_eq!((seat.shows("/"), seat.shows("/.")), (5, 5));
    seat.unmount(".").unwrap();
    assert_eq!((seat.shows("/"), seat.shows("/.")), (5, 5));
}

#[test]
fn a_tree_apart_moves_in() {
    let world = world();
    let first = Seat::first(&world);
    first.mount("/a", 2).unwrap();
    first.mount("/a/sub", 3).unwrap();
    let (copy, apart) = first.mounts.copy_apart(&first.at("/a"), true).unwrap();
    assert_eq!(first.shows("/b"), 1);
    first.mounts.move_mount(&copy, &first.at("/b")).unwrap();
    assert_eq!((first.shows("/b"), first.shows("/b/sub")), (2, 3));
    drop((copy, apart));
    assert_eq!(first.shows("/b/sub"), 3);

    let (root, apart) = first.mounts.mount_apart(world.tmpfs(7), MountFlags::RDONLY);
    first.mounts.move_mount(&root, &first.at("/c")).unwrap();
    assert_eq!(first.shows("/c"), 7);
    // It is in a tree now, and not in the one it was made in.
    drop(apart);
    first.mounts.move_mount(&root, &first.at("/sub")).unwrap();
    assert_eq!((first.shows("/c"), first.shows("/sub")), (1, 7));
    // One that goes nowhere is gone with who holds it.
    let (root, apart) = first
        .mounts
        .mount_apart(world.tmpfs(8), MountFlags::default());
    drop(apart);
    let moved = first.mounts.move_mount(&root, &first.at("/c"));
    assert_eq!(moved, Err(Errno::EINVAL));
}

#[test]
fn a_mount_point_of_another_namespace_is_free_to_go() {
    let world = world();
    let first = Seat::first(&world);
    let second = first.unshare(UserNs::INITIAL);
    second.mount("/a", 2).unwrap();
    let inside = second.at("/a");
    assert_eq!(second.mounts.mount_roots().len(), 3);
    world.rmdir("/a").unwrap();
    assert_eq!(second.mounts.mount_roots().len(), 2);
    assert!(inside.namespace().is_none());
    second.mount("/b", 3).unwrap();
    world.mkdir("/a").unwrap();
    world.rename("/a", "/b", 0).unwrap();
    assert_eq!(second.mounts.mount_roots().len(), 2);
}

#[test]
fn a_whole_filesystem_is_shown_unless_something_covers_it_for_good() {
    let world = world();
    let first = Seat::first(&world);
    let flags = MountFlags::RELATIME;
    let shown = |seat: &Seat| seat.mounts.shows_all_of("tmpfs", flags).unwrap();
    first
        .mounts
        .set_flags(&first.at("/"), false, None, |_| flags)
        .unwrap();
    assert!(shown(&first.unshare(lesser())));
    // Over an empty directory there is nothing to hide.
    first.mount("/a", 2).unwrap();
    world.write_file("/b/file", b"secret");
    first.mounts.unmount(first.at("/a"), true).unwrap();
    first.bind("/a", "/b").unwrap();
    assert!(shown(&first));
    assert!(!shown(&first.unshare(lesser())));
    first.mounts.unmount(first.at("/b"), true).unwrap();
    assert!(shown(&first.unshare(lesser())));
    // Nor is a file like an empty directory.
    first.bind("/b/file", "/b/file").unwrap();
    assert!(!shown(&first.unshare(lesser())));
}

#[test]
fn a_shared_mount_binds_into_itself() {
    let world = world();
    let seat = Seat::first(&world);
    seat.mount("/a", 2).unwrap();
    seat.set("/a", Propagation::Shared);
    let (from, to) = (seat.at("/a"), seat.at("/a/sub"));
    seat.mounts.bind(&from, &to, false).unwrap();
    assert_eq!(seat.groups("/a/sub"), seat.groups("/a"));
    assert_eq!(seat.at("/a/sub").parent_mount_id(), from.mount_id());
}

#[test]
fn a_mount_goes_below_another() {
    let world = world();
    let seat = Seat::first(&world);
    let beneath = |from: &str, over: &str| {
        let (from, over) = (seat.at(from), seat.at(over));
        seat.mounts.move_beneath(&from, &over, &seat.fs.root())
    };
    seat.mount("/a", 2).unwrap();
    seat.mount("/b", 3).unwrap();
    assert_eq!(beneath("/b", "/c"), Err(Errno::EINVAL));
    assert_eq!(beneath("/b", "/"), Err(Errno::EINVAL));
    assert_eq!(beneath("/a", "/a"), Err(Errno::EINVAL));
    assert_eq!(beneath("/b", "/a"), Ok(()));
    assert_eq!((seat.shows("/a"), seat.shows("/b")), (2, 1));
    seat.unmount("/a").unwrap();
    assert_eq!(seat.shows("/a"), 3);

    // Others that hear of it have it below their mount too.
    seat.set("/", Propagation::Shared);
    let other = seat.unshare(UserNs::INITIAL);
    seat.mount("/c", 4).unwrap();
    assert_eq!(other.shows("/c"), 4);
    let (root, _apart) = seat.mounts.copy_apart(&seat.at("/a"), false).unwrap();
    let over = seat.at("/c");
    let done = seat.mounts.move_beneath(&root, &over, &seat.fs.root());
    assert_eq!(done, Ok(()));
    seat.mounts.unmount(seat.at("/c"), true).unwrap();
    assert_eq!((seat.shows("/c"), other.shows("/c")), (3, 3));
}

/// A namespace whose last process lets go of it while an unmount that
/// reaches it runs ends after the unmount, not under the lock it holds.
#[test]
fn a_namespace_ends_during_an_unmount_that_reaches_it() {
    use std::sync::Barrier;
    use std::time::Duration;

    static DONE: AtomicBool = AtomicBool::new(false);
    // A deadlock spins on a lock forever. Say so instead of hanging.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(60));
        if !DONE.load(Ordering::Relaxed) {
            eprintln!("an unmount and the end of a namespace deadlocked");
            std::process::abort();
        }
    });
    let world = world();
    let first = Seat::first(&world);
    first.set("/", Propagation::Shared);
    for _ in 0..20000 {
        let peer = first.unshare(UserNs::INITIAL);
        first.mount("/a", 2).unwrap();
        assert_eq!(peer.shows("/a"), 2);
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                drop(peer);
            });
            start.wait();
            first.unmount("/a").unwrap();
        });
        assert_eq!(first.shows("/a"), 1);
    }
    DONE.store(true, Ordering::Relaxed);
}

/// How many mounts the tests below put in a line.
const MANY: usize = 5000;

impl Seat<'_> {
    fn chdir(&self, path: &str) {
        self.fs.chdir(&self.world.cred, self.at(path)).unwrap();
    }

    /// Mounts `many` filesystems, each on a directory of the one before,
    /// starting at `/sub`.
    fn nest(&self, many: usize) {
        for _ in 0..many {
            self.mount("sub", 2).unwrap();
            self.chdir("sub");
        }
        self.chdir("/");
    }
}

#[test]
fn a_change_goes_down_a_long_line_of_groups() {
    on_a_small_stack(|| {
        let world = world();
        let first = Seat::first(&world);
        first.mount("/a", 2).unwrap();
        first.set("/a", Propagation::Shared);
        let mut last = first.at("/a");
        for _ in 0..MANY {
            // Each hears from the one before, and has a group of its own.
            first.mounts.bind(&last, &first.at("/b"), false).unwrap();
            first.set("/b", Propagation::Slave);
            first.set("/b", Propagation::Shared);
            last = first.at("/b");
        }
        first.mount("/a/sub", 3).unwrap();
        assert_eq!(first.shows("/b/sub"), 3);
        first.unmount("/a/sub").unwrap();
        assert_eq!(first.shows("/b/sub"), 2);
    });
}

#[test]
fn what_a_change_makes_everywhere_fits_or_nothing_changes() {
    let world = world();
    let first = Seat::first(&world);
    first.mount("/a", 2).unwrap();
    first.set("/a", Propagation::Shared);
    first.nest(400);
    for peer in 0..400 {
        let place = format!("/peer{peer}");
        world.mkdir(&place).unwrap();
        first.bind("/a", &place).unwrap();
    }
    let count = || first.mounts.mount_roots().len();
    let before = count();
    // 400 mounts on each of 401 are more than a namespace may have.
    assert_eq!(first.bind("/sub", "/a/a"), Err(Errno::ENOSPC));
    assert_eq!((count(), first.shows("/peer9/a")), (before, 2));
    first.mount("/a/a", 3).unwrap();
    assert_eq!((count(), first.shows("/peer9/a")), (before + 401, 3));
    first.unmount("/a/a").unwrap();
    assert_eq!(count(), before);
}

thread_local! {
    /// How often there is memory before there is none.
    static LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// What `call` returns, with memory only for the first `steps` times that it
/// asks for some, and how often it asked.
fn with_memory<T>(steps: usize, call: impl FnOnce() -> T) -> (T, usize) {
    fn has_some() -> bool {
        let left = LEFT.get().checked_sub(1);
        left.inspect(|&left| LEFT.set(left)).is_some()
    }
    vfs::set_room(|_| has_some());
    // SAFETY: the memory is the global allocator's.
    unsafe {
        asked::set_source(|layout| {
            let start = has_some().then(|| alloc::alloc(layout));
            start.and_then(NonNull::new)
        })
    }
    LEFT.set(steps);
    let result = call();
    (result, steps - LEFT.replace(usize::MAX))
}

/// A change that copies many mounts at once.
type Change = for<'a> fn(&Seat<'a>) -> Result<()>;

/// `/a` and `/b` hear of each other, `/c` hears of both, and `/sub` has a
/// line of private mounts, which are of the filesystem returned.
fn with_many(world: &World) -> (Seat<'_>, Weak<Tmpfs>) {
    let first = Seat::first(world);
    first.mount("/a", 2).unwrap();
    first.set("/a", Propagation::Shared);
    first.bind("/a", "/b").unwrap();
    first.bind("/a", "/c").unwrap();
    first.set("/c", Propagation::Slave);
    let fs = world.tmpfs(3);
    let mounts = &first.mounts;
    let flags = MountFlags::default();
    mounts.mount(&first.at("/sub"), fs.clone(), flags).unwrap();
    world.mkdir("/sub/sub").unwrap();
    for _ in 0..150 {
        let (from, to) = (first.at("/sub"), first.at("sub"));
        mounts.bind(&from, &to, false).unwrap();
        first.chdir("sub");
    }
    first.chdir("/");
    (first, Arc::downgrade(&fs))
}

/// A mount, the one that it is on, and with whom it shares.
type Shown = (u64, u64, Option<u32>, Option<u32>, bool);

fn all_mounts(seat: &Seat) -> Vec<Shown> {
    let mut all = Vec::new();
    seat.mounts.visit_roots(|root| {
        let groups = root.peer_groups(&seat.fs.root());
        let (id, parent) = (root.mount_id(), root.parent_mount_id());
        all.push((id, parent, groups.shared, groups.master, groups.unbindable));
    });
    all
}

fn copied(seat: &Seat, owner: UserNs) -> Result<()> {
    let counted = owner.count(NsKind::Mount, 0).unwrap();
    let copy = seat.mounts.copy(owner, 2, counted, &seat.fs.fork());
    copy.map(|_| ())
}

#[test]
fn a_change_without_memory_leaves_no_trace_at_any_step() {
    let changes: [(&str, Change); 9] = [
        ("a namespace", |seat| copied(seat, UserNs::INITIAL)),
        ("a lesser one", |seat| copied(seat, lesser())),
        ("a bind mount", |seat| seat.bind("/sub", "/sub/sub")),
        ("one that is heard of", |seat| seat.bind("/sub", "/a/a")),
        ("a move", |seat| {
            let (from, to) = (seat.at("/sub/sub"), seat.at("/b/a"));
            seat.mounts.move_mount(&from, &to)
        }),
        ("a tree apart", |seat| {
            let copy = seat.mounts.copy_apart(&seat.at("/sub"), true);
            copy.map(|_| ())
        }),
        ("sharing", |seat| {
            let (at, to) = (seat.at("/sub"), Propagation::Shared);
            seat.mounts.set_propagation(&at, to, true)
        }),
        ("an unmount", |seat| {
            seat.mounts.unmount(seat.at("/sub"), true)
        }),
        ("one that is heard of, too", |seat| {
            seat.mounts.unmount(seat.at("/a"), true)
        }),
    ];
    for (what, change) in changes {
        let steps = {
            let world = world();
            let (first, _) = with_many(&world);
            let (done, steps) = with_memory(usize::MAX - 1, || change(&first));
            assert_eq!(done, Ok(()), "{what}");
            steps
        };
        assert!(steps > 2, "{what} asks {steps} times");
        let world = world();
        let (first, fs) = with_many(&world);
        let before = all_mounts(&first);
        for step in 0..steps {
            let (done, asked) = with_memory(step, || change(&first));
            assert_eq!((done, asked), (Err(Errno::ENOMEM), step), "{what}");
            assert_eq!(all_mounts(&first), before, "{what} after {step} steps");
        }
        // The last that leaves a group hears of nobody, unless one is left in
        // it that no namespace has.
        for path in ["/a", "/b"] {
            first.set(path, Propagation::Slave);
        }
        assert_eq!(first.groups("/b"), (None, None), "{what}");
        assert_eq!(first.groups("/c"), (None, None), "{what}");
        // The line, and the mount that it is on.
        for _ in 0..2 {
            first.unmount("/sub").unwrap();
        }
        assert_eq!(fs.strong_count(), 0, "{what} keeps a filesystem");
    }
}

/// Fails before the first copy is made, between two and once some of them are
/// in their places, where other mounts are already.
#[test]
fn a_mount_that_many_hear_of_leaves_no_trace_without_memory() {
    let world = world();
    let first = Seat::first(&world);
    first.mount("/a", 2).unwrap();
    first.set("/a", Propagation::Shared);
    first.mount("/sub", 3).unwrap();
    for peer in 0..200 {
        let place = format!("/sub/peer{peer}");
        world.mkdir(&place).unwrap();
        first.bind("/a", &place).unwrap();
        first.set(&place, Propagation::Slave);
        if peer % 2 == 0 {
            first.mount(&format!("{place}/a"), 4).unwrap();
        }
    }
    first.mount("/b", 5).unwrap();
    let shows = |peer: usize| first.shows(&format!("/sub/peer{peer}/a"));
    let shown = || (0..200).map(shows).collect::<Vec<_>>();
    let (before, shown_before) = (all_mounts(&first), shown());
    let change = || {
        let (from, to) = (first.at("/b"), first.at("/a/a"));
        first.mounts.move_mount(&from, &to)
    };
    let mut steps = 0;
    while with_memory(steps, change).0 == Err(Errno::ENOMEM) {
        assert_eq!(all_mounts(&first), before, "after {steps} steps");
        assert_eq!(shown(), shown_before, "after {steps} steps");
        steps += 1;
    }
    assert!(steps > 9, "{steps} steps");
    assert_eq!((first.shows("/a/a"), shows(0), shows(1)), (5, 4, 5));
    first.unmount("/sub/peer0/a").unwrap();
    assert_eq!(shows(0), 5);
}

/// All of it happens under the lock that every mount of the machine takes. As
/// many mounts go in one large tree as in all the small ones, so that both
/// take about as long and look at as much memory.
#[test]
fn the_time_to_unmount_grows_with_the_mounts_and_not_their_square() {
    const MOUNTS: usize = 64_000;
    let time = |trees: usize| {
        let worlds: Vec<World> = (0..trees).map(|_| world()).collect();
        let seats: Vec<Seat> = worlds
            .iter()
            .map(|world| with_peers_in_sub(world, MOUNTS / trees))
            .collect();
        let start = own_time();
        for seat in &seats {
            seat.unmount("/sub").unwrap();
        }
        own_time() - start
    };
    let shortest = |trees| (0..3).map(|_| time(trees)).min().unwrap();
    let (small, large) = (shortest(500), shortest(1));
    // Memory that is slower than the caches makes it twice as long. A look at
    // all of its group for each mount that leaves it makes it 70 times.
    assert!(large < small * 12, "{small:?} became {large:?}");
}

/// A tree with a mount in `/sub` that has `count` others below it, all of them
/// in one group.
fn with_peers_in_sub(world: &World, count: usize) -> Seat<'_> {
    let first = Seat::first(world);
    first.mount("/a", 2).unwrap();
    first.set("/a", Propagation::Shared);
    first.mount("/sub", 3).unwrap();
    for peer in 0..count {
        let place = format!("/sub/peer{peer}");
        world.mkdir(&place).unwrap();
        first.bind("/a", &place).unwrap();
    }
    first
}

/// How long this thread was on a CPU.
fn own_time() -> Duration {
    extern "C" {
        fn clock_gettime(clock: i32, time: *mut [i64; 2]) -> i32;
    }
    const OF_THREAD: i32 = if cfg!(target_os = "macos") { 16 } else { 3 };
    let mut time = [0; 2];
    // SAFETY: the time has the two words of a `timespec`.
    assert_eq!(unsafe { clock_gettime(OF_THREAD, &mut time) }, 0);
    Duration::new(time[0] as u64, time[1] as u32)
}

/// A tree with a mount on each of `count` directories in `/sub`.
fn with_mounts_in_sub(world: &World, count: usize) -> Seat<'_> {
    let first = Seat::first(world);
    first.mount("/sub", 2).unwrap();
    first.mount("/a", 3).unwrap();
    for number in 0..count {
        let place = format!("/sub/{number}");
        world.mkdir(&place).unwrap();
        first
            .mounts
            .bind(&first.at("/a"), &first.at(&place), false)
            .unwrap();
    }
    first
}

/// This happens under the same lock.
#[test]
fn the_time_to_bind_does_not_grow_with_the_mounts_beside_it() {
    let time = |count: usize| {
        let world = world();
        let first = with_mounts_in_sub(&world, count);
        let (from, to) = (first.at("/sub"), first.at("/b"));
        let start = std::time::Instant::now();
        for _ in 0..100 {
            first.mounts.bind(&from, &to, false).unwrap();
        }
        start.elapsed()
    };
    let shortest = |count| (0..3).map(|_| time(count)).min().unwrap();
    let (few, many) = (shortest(100), shortest(12_800));
    // A look at each of them would take 128 times as long.
    assert!(many < few * 32, "{few:?} became {many:?}");
}

#[test]
fn a_mount_that_must_stay_is_found_among_many() {
    for stays in [0, 150, 299] {
        let world = world();
        let first = Seat::first(&world);
        first.mount("/sub", 2).unwrap();
        let place = |number: usize| format!("/sub/{number}");
        for number in 0..300 {
            world.mkdir(&place(number)).unwrap();
        }
        first.mount(&place(stays), 3).unwrap();
        let lesser = first.unshare(lesser());
        let bind = |from: &str, to: &str| {
            let (from, to) = (lesser.at(from), lesser.at(to));
            lesser.mounts.bind(&from, &to, false)
        };
        // Its own ones may be left out.
        for number in (0..300).filter(|&number| number != stays) {
            bind("/a", &place(number)).unwrap();
        }
        assert_eq!(bind("/sub", "/b"), Err(Errno::EINVAL), "{stays}");
        bind("/sub/a", "/b").unwrap();
    }
}

#[test]
fn a_copy_of_a_mount_that_must_stay_stays_too() {
    let world = world();
    let first = Seat::first(&world);
    first.mount("/a", 2).unwrap();
    first.mount("/a/sub", 3).unwrap();
    let lesser = first.unshare(lesser());
    lesser.bind("/a", "/b").unwrap();
    let alone = |from: &str| {
        let (from, to) = (lesser.at(from), lesser.at("/c"));
        lesser.mounts.bind(&from, &to, false)
    };
    assert_eq!(alone("/b"), Err(Errno::EINVAL));
    alone("/b/a").unwrap();
}

#[test]
fn an_unmount_spares_all_that_leads_to_a_mount_that_stays() {
    let world = world();
    let first = Seat::first(&world);
    first.set("/", Propagation::Shared);
    let slave = first.unshare(UserNs::INITIAL);
    slave.set("/", Propagation::Slave);
    let last = "/a/sub/sub";
    for (path, minor) in [("/a", 2), ("/a/sub", 3), (last, 4), ("/a/b", 5)] {
        first.mount(path, minor).unwrap();
    }
    slave.mount(last, 9).unwrap();
    first.unmount("/a").unwrap();
    let shown = ["/a", "/a/sub", last, "/a/b"].map(|path| slave.shows(path));
    assert_eq!(shown, [2, 3, 9, 2]);
    // What it covered whole went from below it.
    slave.unmount(last).unwrap();
    assert_eq!(slave.shows(last), 3);
}

#[test]
fn a_long_line_of_mounts_goes() {
    on_a_small_stack(|| {
        let world = world();
        let first = Seat::first(&world);
        first.nest(MANY);
        // A copy that is refused was in no namespace.
        let user = cred::Cred::user(1000, 1000);
        let copy = first.mounts.copy_unmapped(&first.at("/sub"), true, &user);
        assert_eq!(copy.err(), Some(Errno::EPERM));

        // Mounts that must stay go on covering what they are on, out of any
        // tree, for as long as somebody is there.
        let lesser = first.unshare(lesser());
        lesser.bind("/sub", "/b").unwrap();
        lesser.chdir("/b");
        lesser.unmount("/b").unwrap();
        assert_eq!(lesser.shows("sub"), 2);
        lesser.chdir("/");
    });
}

/// A filesystem whose end takes until somebody says so.
struct Lingering {
    files: Arc<Tmpfs>,
    ends: mpsc::Sender<()>,
    may_end: Mutex<mpsc::Receiver<()>>,
}

impl FileSystem for Lingering {
    fn root(&self) -> Arc<dyn Inode> {
        self.files.root()
    }
    fn name_lock(&self) -> Option<&NameLock> {
        self.files.name_lock()
    }
    fn dev(&self) -> Dev {
        self.files.dev()
    }
    fn name(&self) -> &'static str {
        "lingering"
    }
    fn unmounted(&self) {
        self.ends.send(()).unwrap();
        self.may_end.lock().unwrap().recv().unwrap();
    }
}

/// A directory that goes takes the mounts on it in other namespaces along.
/// Names around it change while the filesystem of one takes long to end.
#[test]
fn names_change_while_a_filesystem_ends() {
    let world = world();
    let first = Seat::first(&world);
    let second = first.unshare(UserNs::INITIAL);
    for at in ["/a", "/b"] {
        let (ends, ended) = mpsc::channel();
        let (end, may_end) = mpsc::channel();
        let lingering = Lingering {
            files: world.tmpfs(7),
            ends,
            may_end: Mutex::new(may_end),
        };
        let place = second.at(at);
        second
            .mounts
            .mount(&place, Arc::new(lingering), MountFlags::default())
            .unwrap();
        drop(place);
        let (done, changed) = mpsc::channel();
        thread::scope(|scope| {
            let remover = scope.spawn(|| match at {
                "/a" => world.rmdir(at),
                _ => world.rename("/c", at, 0),
            });
            ended.recv().unwrap();
            scope.spawn(|| {
                world.write_file("/file", b"");
                world.rename("/file", "/other", 0).unwrap();
                world.unlink("/other").unwrap();
                done.send(()).unwrap();
            });
            let changed = changed.recv_timeout(Duration::from_secs(20));
            end.send(()).unwrap();
            changed.expect("others change names meanwhile");
            remover.join().unwrap().unwrap();
        });
    }
}

/// A filesystem of one directory, whose name goes between the look of a mount
/// at the name and the moment the mount is on it.
struct Going {
    lock: NameLock,
    root: Arc<Above>,
}

/// The root, with the directory in it.
struct Above(Arc<Place>);

struct Place {
    looks: mpsc::Sender<()>,
    is_gone: Mutex<mpsc::Receiver<()>>,
}

impl FileSystem for Going {
    fn root(&self) -> Arc<dyn Inode> {
        self.root.clone()
    }
    fn name_lock(&self) -> Option<&NameLock> {
        Some(&self.lock)
    }
    fn dev(&self) -> Dev {
        Dev::new(0, 831)
    }
    fn name(&self) -> &'static str {
        "going"
    }
}

impl Inode for Above {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Directory, 0o755)
    }
    fn setattr(&self, _: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }
    fn lookup(&self, _: &[u8]) -> Result<Arc<dyn Inode>> {
        Ok(self.0.clone())
    }
    fn rmdir(&self, _: &[u8]) -> Result<()> {
        Ok(())
    }
}

impl Inode for Place {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(2, FileType::Directory, 0o755)
    }
    fn setattr(&self, _: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }
    fn mountable(&self) -> bool {
        self.looks.send(()).unwrap();
        let is_gone = self.is_gone.lock().unwrap();
        is_gone.recv_timeout(Duration::from_secs(20)).unwrap();
        true
    }
}

/// A mount does not stay on a directory whose name goes at the same moment.
#[test]
fn a_mount_and_the_end_of_its_place_at_once() {
    let world = world();
    let first = Seat::first(&world);
    let (looks, looked) = mpsc::channel();
    let (gone, is_gone) = mpsc::channel();
    let place = Place {
        looks,
        is_gone: Mutex::new(is_gone),
    };
    let going = Going {
        lock: NameLock::new(),
        root: Arc::new(Above(Arc::new(place))),
    };
    let flags = MountFlags::default();
    first
        .mounts
        .mount(&first.at("/a"), Arc::new(going), flags)
        .unwrap();
    let second = first.unshare(UserNs::INITIAL);
    let place = second.at("/a/place");
    let filesystem = world.tmpfs(7);
    thread::scope(|scope| {
        let mount = scope.spawn(|| second.mounts.mount(&place, filesystem.clone(), flags));
        looked.recv_timeout(Duration::from_secs(20)).unwrap();
        world.rmdir("/a/place").unwrap();
        gone.send(()).unwrap();
        mount.join().unwrap().unwrap();
    });
    assert_eq!(Arc::strong_count(&filesystem), 1, "it is still mounted");
}

/// Spins, for the other thread to be in the middle of something short.
fn wait_for(it: &AtomicBool) {
    while !it.load(Ordering::Acquire) {
        hint::spin_loop();
    }
}

/// Who removes a directory sees the mount on it at any moment of a
/// `pivot_root` that puts another one there.
#[test]
fn a_pivot_and_the_end_of_its_place_at_once() {
    let world = world();
    let first = Seat::first(&world);
    for _ in 0..200 {
        world.mkdir("/place").unwrap();
        let second = first.unshare(UserNs::INITIAL);
        second.mount("/place", 2).unwrap();
        // Each has a directory for the other to go to.
        let outer = [second.at("/place"), second.at("/place/a")];
        second.mount("/place/a", 3).unwrap();
        let inner = [second.at("/place/a"), second.at("/place/a/a")];
        let mut turns = [(&outer, &inner), (&inner, &outer)].into_iter().cycle();
        let mut turn = || {
            let ([root, _], [new, old]) = turns.next().unwrap();
            second.mounts.pivot_root(root, new, old)
        };
        let [is_turning, is_gone] = [false; 2].map(AtomicBool::new);
        thread::scope(|scope| {
            scope.spawn(|| {
                wait_for(&is_turning);
                world.rmdir("/place").unwrap();
                is_gone.store(true, Ordering::Release);
            });
            for _ in 0..4 {
                turn().unwrap();
            }
            is_turning.store(true, Ordering::Release);
            while turn().is_ok() && !is_gone.load(Ordering::Acquire) {
                hint::spin_loop();
            }
        });
        assert_eq!(turn(), Err(Errno::EINVAL), "they are still mounted");
    }
}

/// A copy of a tree of mounts does not keep one on a directory whose name
/// goes while the copy is made.
#[test]
fn a_recursive_bind_and_the_end_of_a_place_at_once() {
    let world = world();
    let first = Seat::first(&world);
    let second = first.unshare(UserNs::INITIAL);
    let place = "/a/place";
    let filesystem = world.tmpfs(7);
    let flags = MountFlags::default();
    // Enough for the copy to take a while.
    for number in 0..300 {
        let other = format!("/a/{number}");
        world.mkdir(&other).unwrap();
        second.bind("/b", &other).unwrap();
    }
    for _ in 0..50 {
        world.mkdir(place).unwrap();
        second
            .mounts
            .mount(&second.at(place), filesystem.clone(), flags)
            .unwrap();
        let (from, to) = (second.at("/a"), second.at("/c"));
        let is_copying = AtomicBool::new(false);
        thread::scope(|scope| {
            scope.spawn(|| {
                wait_for(&is_copying);
                world.rmdir(place).unwrap();
            });
            is_copying.store(true, Ordering::Release);
            second.mounts.bind(&from, &to, true).unwrap();
        });
        assert_eq!(Arc::strong_count(&filesystem), 1, "it is still mounted");
        second.unmount("/c").unwrap();
    }
}

/// A copy of a namespace does not keep a mount on a directory whose name goes
/// while the copy is made.
#[test]
fn a_copy_and_the_end_of_a_place_at_once() {
    let world = world();
    let first = Seat::first(&world);
    let (looks, looked) = mpsc::channel();
    let (go_on, goes_on) = mpsc::channel();
    let place = Place {
        looks,
        is_gone: Mutex::new(goes_on),
    };
    let going = Going {
        root: Arc::new(Above(Arc::new(place))),
        lock: NameLock::new(),
    };
    let flags = MountFlags::default();
    first
        .mounts
        .mount(&first.at("/a"), Arc::new(going), flags)
        .unwrap();
    let held = first.at("/a/place");
    for _ in 0..20 {
        let second = first.unshare(UserNs::INITIAL);
        let filesystem = world.tmpfs(7);
        world.mkdir("/place").unwrap();
        second
            .mounts
            .mount(&second.at("/place"), filesystem.clone(), flags)
            .unwrap();
        let _copy = thread::scope(|scope| {
            // Holds the trees while the two others come for them.
            scope.spawn(|| first.mounts.mount(&held, world.tmpfs(8), flags).unwrap());
            looked.recv_timeout(Duration::from_secs(20)).unwrap();
            scope.spawn(|| world.rmdir("/place").unwrap());
            thread::sleep(Duration::from_millis(10));
            let copy = scope.spawn(|| second.unshare(UserNs::INITIAL));
            thread::sleep(Duration::from_millis(10));
            go_on.send(()).unwrap();
            copy.join().unwrap()
        });
        assert_eq!(Arc::strong_count(&filesystem), 1, "it is still mounted");
        first.mounts.unmount(first.at("/a/place"), true).unwrap();
    }
}
