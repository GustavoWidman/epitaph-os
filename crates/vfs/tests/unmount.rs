//! Once an unmount returns and no file or directory of the mount is in use,
//! the filesystem has ended, whoever looked at it meanwhile.

#[path = "all/common/mod.rs"]
mod common;

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Once};
use std::thread;
use std::time::Duration;

use common::*;
use cred::{Cred, NsKind, UserNs};
use vfs::tmpfs::Tmpfs;
use vfs::{Dev, Errno, FileSystem, Inode, MountFlags, NameLock, Propagation, Result};

const CPUS: usize = 4;

thread_local! {
    static HERE: Cell<usize> = const { Cell::new(0) };
}

/// A filesystem that takes a while to end and says once it has.
struct Ending {
    files: Arc<Tmpfs>,
    has_ended: Arc<AtomicBool>,
}

impl FileSystem for Ending {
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
        "ending"
    }
    fn unmounted(&self) {
        thread::sleep(Duration::from_micros(50));
        self.has_ended.store(true, Ordering::SeqCst);
    }
}

/// Says that other threads are to end, also if a test fails.
struct Over<'a>(&'a AtomicBool);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn world() -> World {
    static INIT: Once = Once::new();
    INIT.call_once(|| vfs::init_cpus(|| CPUS, || HERE.get()));
    let world = World::new();
    world.mkdir("/mnt").unwrap();
    world.fs.share();
    world
}

/// Mounts a filesystem with `/mnt/dir/file` and returns what says that it
/// has ended.
fn mount(world: &World) -> Arc<AtomicBool> {
    let has_ended = Arc::new(AtomicBool::new(false));
    let fs = Ending {
        files: world.tmpfs(2),
        has_ended: has_ended.clone(),
    };
    let at = world.lookup("/mnt").unwrap();
    let mounted = world.mounts.mount(&at, Arc::new(fs), MountFlags::default());
    mounted.unwrap();
    world.mkdir("/mnt/dir").unwrap();
    world.write_file("/mnt/dir/file", b"above");
    has_ended
}

fn unmount(world: &World, detach: bool) -> Result<()> {
    let at = world.lookup("/mnt").unwrap();
    world.mounts.unmount(at, detach)
}

/// A walk takes its hold of a mount on the way. It may come to one that is
/// about to be unmounted, but never holds it on its own afterwards.
#[test]
fn a_walk_does_not_end_a_filesystem_after_its_unmount() {
    const ROUNDS: usize = 20_000;
    let world = world();
    let is_over = AtomicBool::new(false);
    let mut early = 0;
    thread::scope(|scope| {
        let _over = Over(&is_over);
        for cpu in 1..CPUS {
            let (world, is_over) = (&world, &is_over);
            scope.spawn(move || {
                HERE.set(cpu);
                while !is_over.load(Ordering::Relaxed) {
                    let _ = world.stat("/mnt/dir/file");
                    let _ = world.stat("/mnt");
                }
            });
        }
        for _ in 0..ROUNDS {
            let has_ended = mount(&world);
            while let Err(err) = unmount(&world, false) {
                assert_eq!(err, Errno::EBUSY);
            }
            early += usize::from(!has_ended.load(Ordering::SeqCst));
        }
    });
    assert_eq!(early, 0, "of {ROUNDS} unmounts returned too early");
}

/// Nobody unmounts a filesystem with a file open or a working directory in
/// it, whatever walks there are meanwhile that move holds between CPUs.
#[test]
fn a_mount_in_use_stays_busy_while_its_holds_move() {
    let world = world();
    mount(&world);
    for _ in 0..10_000 {
        world.stat("/mnt/dir/file").unwrap();
    }
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        let _over = Over(&is_over);
        scope.spawn(|| {
            let mut held = world.lookup("/mnt/dir").unwrap();
            while !is_over.load(Ordering::Relaxed) {
                HERE.set((HERE.get() + 1) % CPUS);
                held = held.clone();
            }
        });
        thread::sleep(Duration::from_millis(10));
        for round in 0..50_000 {
            assert_eq!(unmount(&world, false), Err(Errno::EBUSY), "round {round}");
        }
    });
    unmount(&world, false).unwrap();
}

/// Who reads a table of mounts does not end the filesystem of one either.
#[test]
fn an_unmount_waits_for_who_looks_at_the_mount() {
    let world = world();
    for detach in [false, true] {
        for by_id in [false, true] {
            let has_ended = mount(&world);
            let id = world.lookup("/mnt").unwrap().mount_id();
            let (looks, looked_at) = mpsc::channel();
            let (go_on, goes_on) = mpsc::channel::<()>();
            thread::scope(|scope| {
                // The other thread ends too if this one fails.
                let (world, go_on) = (&world, go_on);
                scope.spawn(move || {
                    let look = || {
                        looks.send(()).unwrap();
                        goes_on.recv().unwrap();
                    };
                    if by_id {
                        let _at = world.mounts.listed_root(id).unwrap();
                        return look();
                    }
                    world.mounts.visit_roots(|at| {
                        if at.mount_id() == id {
                            look();
                        }
                    });
                });
                looked_at.recv().unwrap();
                let unmounts = scope.spawn(move || unmount(world, detach));
                while world.mounts.listed_root(id).is_some() {
                    thread::yield_now();
                }
                thread::sleep(Duration::from_millis(5));
                assert!(!unmounts.is_finished());
                assert!(!has_ended.load(Ordering::SeqCst));
                go_on.send(()).unwrap();
                unmounts.join().unwrap().unwrap();
                assert!(has_ended.load(Ordering::SeqCst));
            });
        }
    }
}

/// The last file in a mount that is out of the tree ends the filesystem, not
/// the unmount, which does not wait for it.
#[test]
fn an_unmount_does_not_wait_for_files() {
    let world = world();
    let has_ended = mount(&world);
    let file = world.open("/mnt/dir/file", RDONLY, 0).unwrap();
    unmount(&world, true).unwrap();
    assert!(!has_ended.load(Ordering::SeqCst));
    world.files.close(file).unwrap();
    assert!(has_ended.load(Ordering::SeqCst));
}

/// Tables of mounts show the groups of shared ones, whose members may be in
/// namespaces that end meanwhile, some of them with whoever reads.
#[test]
fn namespaces_end_while_others_read_the_tables() {
    let world = world();
    mount(&world);
    let root = world.lookup("/").unwrap();
    let shared = world
        .mounts
        .set_propagation(&root, Propagation::Shared, true);
    shared.unwrap();
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        let _over = Over(&is_over);
        for cpu in 1..CPUS {
            let (world, root, is_over) = (&world, &root, &is_over);
            scope.spawn(move || {
                HERE.set(cpu);
                while !is_over.load(Ordering::Relaxed) {
                    world.vfs.visit_every_mount(|at| {
                        at.peer_groups(root);
                        at.name_within(root);
                    });
                }
            });
        }
        for inode in 1..2_000 {
            let owner = match inode % 2 {
                0 => UserNs::INITIAL,
                _ => Cred::root().enter_new_user_ns(9).unwrap().user_ns,
            };
            let counted = owner.count(NsKind::Mount, 0).unwrap();
            let fs = world.fs.fork();
            let ns = world.mounts.copy(owner, inode, counted, &fs).unwrap();
            drop(fs);
            drop(ns);
        }
    });
}
