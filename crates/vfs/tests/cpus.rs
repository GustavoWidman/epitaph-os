//! What is kept once for each CPU when it is used a lot: the count of who
//! uses a mount, and the directories that the threads of a process share.

#[path = "all/common/mod.rs"]
mod common;

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once, Weak};
use std::thread::{self, Scope, ScopedJoinHandle};
use std::time::Duration;

use abi::{AtFlags, AT_FDCWD};
use common::*;
use vfs::tmpfs::Tmpfs;
use vfs::{Dev, Errno, MountFlags, Path, Propagation, Result};

const CPUS: usize = 4;
/// Walks after which whatever they use has a place for each CPU.
const A_LOT: usize = 10_000;

thread_local! {
    static HERE: Cell<usize> = const { Cell::new(0) };
}

/// Runs `f` as if on CPU `cpu`.
fn on<R>(cpu: usize, f: impl FnOnce() -> R) -> R {
    let before = HERE.replace(cpu);
    let result = f();
    HERE.set(before);
    result
}

/// `/mnt`, with a filesystem that has `/mnt/dir/file`, and `/dir/file` with
/// other contents. Threads share the context.
fn world() -> World {
    static INIT: Once = Once::new();
    INIT.call_once(|| vfs::init_cpus(|| CPUS, || HERE.get()));
    let world = World::new();
    for dir in ["/mnt", "/dir", "/other"] {
        world.mkdir(dir).unwrap();
    }
    world.write_file("/dir/file", b"below");
    world.fs.share();
    world
}

fn mount(world: &World) -> Weak<Tmpfs> {
    let tmpfs = world.tmpfs(2);
    let weak = Arc::downgrade(&tmpfs);
    let at = world.lookup("/mnt").unwrap();
    let mounted = world.mounts.mount(&at, tmpfs, MountFlags::default());
    mounted.unwrap();
    world.mkdir("/mnt/dir").unwrap();
    world.write_file("/mnt/dir/file", b"above");
    weak
}

fn use_a_lot(world: &World, path: &str) {
    for _ in 0..A_LOT {
        world.lookup(path).unwrap();
    }
}

fn unmount(world: &World, path: &str) -> Result<()> {
    let at = world.lookup(path).unwrap();
    world.mounts.unmount(at, false)
}

/// Has another thread unmount `/mnt`, which is the mount `id` and which the
/// caller looks at. That goes out of the tree at once, but the filesystem
/// stays and the unmount waits.
fn unmount_elsewhere<'scope, 'env>(
    scope: &'scope Scope<'scope, 'env>,
    world: &'env World,
    (id, fs): (u64, &Weak<Tmpfs>),
) -> ScopedJoinHandle<'scope, Result<()>> {
    let unmounts = scope.spawn(|| on(1, || unmount(world, "/mnt")));
    while world.mounts.listed_root(id).is_some() {
        thread::yield_now();
    }
    thread::sleep(Duration::from_millis(5));
    assert!(!unmounts.is_finished());
    assert!(!is_gone(world, fs));
    unmounts
}

fn is_gone(world: &World, fs: &Weak<Tmpfs>) -> bool {
    world.vfs.forget_dentries();
    fs.strong_count() == 0
}

#[test]
fn a_mount_is_busy_whichever_cpu_holds_it() {
    let world = world();
    let fs = mount(&world);
    use_a_lot(&world, "/mnt/dir/file");
    for cpu in 0..CPUS {
        let fd = on(cpu, || world.open("/mnt/dir/file", RDONLY, 0).unwrap());
        let file = world.file(fd);
        for at in 0..CPUS {
            assert_eq!(on(at, || unmount(&world, "/mnt")), Err(Errno::EBUSY));
        }
        // It may be closed elsewhere than it was opened.
        on((cpu + 1) % CPUS, || world.files.close(fd).unwrap());
        assert_eq!(unmount(&world, "/mnt"), Err(Errno::EBUSY));
        drop(file);
    }
    on(1, || unmount(&world, "/mnt")).unwrap();
    assert!(is_gone(&world, &fs));
    assert_eq!(world.read_file("/mnt/dir/file"), Err(Errno::ENOENT));
}

#[test]
fn only_a_path_kept_from_the_mount_table_keeps_a_mount_busy() {
    for hot in [false, true] {
        let world = world();
        let fs = mount(&world);
        if hot {
            use_a_lot(&world, "/mnt/dir/file");
        }
        let id = world.lookup("/mnt").unwrap().mount_id();
        thread::scope(|scope| {
            let mut unmounts = None;
            world.mounts.visit_roots(|at| {
                if at.mount_id() == id {
                    let held = at.clone();
                    assert_eq!(on(1, || unmount(&world, "/mnt")), Err(Errno::EBUSY));
                    drop(held);
                    unmounts = Some(unmount_elsewhere(scope, &world, (id, &fs)));
                    assert_eq!(at.mount_id(), id);
                }
            });
            unmounts.unwrap().join().unwrap().unwrap();
        });
        assert!(is_gone(&world, &fs));
    }
}

#[test]
fn a_reader_of_the_mount_table_does_not_keep_a_mount_that_moves() {
    for hot in [false, true] {
        let world = world();
        let fs = mount(&world);
        if hot {
            use_a_lot(&world, "/mnt/dir/file");
        }
        let id = world.lookup("/mnt").unwrap().mount_id();
        thread::scope(|scope| {
            let mut unmounts = None;
            world.mounts.visit_roots(|at| {
                if at.mount_id() == id && unmounts.is_none() {
                    for (from, to) in [("/mnt", "/other"), ("/other", "/mnt")] {
                        let (at, place) = (world.lookup(from).unwrap(), world.lookup(to).unwrap());
                        world.mounts.move_mount(&at, &place).unwrap();
                    }
                    unmounts = Some(unmount_elsewhere(scope, &world, (id, &fs)));
                    assert_eq!(at.mount_id(), id);
                }
            });
            unmounts.unwrap().join().unwrap().unwrap();
        });
        assert!(is_gone(&world, &fs));
    }
}

#[test]
fn a_mount_out_of_the_tree_lasts_as_long_as_its_files() {
    let world = world();
    let fs = mount(&world);
    use_a_lot(&world, "/mnt/dir/file");
    let held: Vec<Path> = (0..CPUS)
        .map(|cpu| on(cpu, || world.lookup("/mnt/dir").unwrap()))
        .collect();
    let at = world.lookup("/mnt").unwrap();
    world.mounts.unmount(at, true).unwrap();
    assert_eq!(world.read_file("/mnt/dir/file"), Err(Errno::ENOENT));
    // More places in it may come of those there are.
    let more: Vec<Path> = held.iter().map(|path| on(2, || path.clone())).collect();
    drop(held);
    for path in &more {
        world.fs.chdir(&world.cred, path.clone()).unwrap();
        assert_eq!(world.read_file("file").unwrap(), b"above");
    }
    world.fs.chdir(&world.cred, world.vfs.root()).unwrap();
    assert!(!is_gone(&world, &fs));
    drop(more);
    assert!(is_gone(&world, &fs));
}

#[test]
fn a_mount_that_moves_is_still_counted() {
    let world = world();
    let fs = mount(&world);
    use_a_lot(&world, "/mnt/dir/file");
    let held = on(1, || world.lookup("/mnt/dir").unwrap());
    for (from, to) in [("/mnt", "/other"), ("/other", "/mnt")] {
        let (at, place) = (world.lookup(from).unwrap(), world.lookup(to).unwrap());
        world.mounts.move_mount(&at, &place).unwrap();
        drop((at, place));
        assert_eq!(on(2, || unmount(&world, to)), Err(Errno::EBUSY));
    }
    drop(held);
    on(3, || unmount(&world, "/mnt")).unwrap();
    assert!(is_gone(&world, &fs));
}

#[test]
fn an_echo_is_busy_whichever_cpu_holds_it() {
    let world = world();
    for path in ["/dir", "/other"] {
        let at = world.lookup(path).unwrap();
        let mounted = world
            .mounts
            .mount(&at, world.tmpfs(7), MountFlags::default());
        mounted.unwrap();
    }
    world.mkdir("/dir/below").unwrap();
    let shared = world.lookup("/dir").unwrap();
    let set = world
        .mounts
        .set_propagation(&shared, Propagation::Shared, false);
    set.unwrap();
    let at = world.lookup("/other").unwrap();
    world.mounts.bind(&shared, &at, false).unwrap();
    drop((shared, at));
    let below = world.lookup("/dir/below").unwrap();
    let mounted = world
        .mounts
        .mount(&below, world.tmpfs(8), MountFlags::default());
    mounted.unwrap();
    drop(below);
    use_a_lot(&world, "/other/below");
    let held = on(3, || world.lookup("/other/below").unwrap());
    assert_eq!(unmount(&world, "/dir/below"), Err(Errno::EBUSY));
    drop(held);
    unmount(&world, "/dir/below").unwrap();
}

#[test]
fn a_shared_context_is_the_same_on_every_cpu() {
    let world = world();
    let fs = mount(&world);
    use_a_lot(&world, "/dir/file");
    let cwd = |at: usize| on(at, || world.fs.getcwd().unwrap());
    let name = |path: &str| path.as_bytes().to_vec();
    for cpu in 0..CPUS {
        on(cpu, || world.chdir("/mnt/dir").unwrap());
        for at in 0..CPUS {
            assert_eq!(cwd(at), name("/mnt/dir"));
            assert_eq!(on(at, || world.read_file("file").unwrap()), b"above");
        }
        on(cpu, || world.chdir("/dir").unwrap());
        assert_eq!(
            world.fs.set_umask(0o100 + cpu as u32),
            [0o22, 0o100, 0o101, 0o102][cpu]
        );
        for at in 0..CPUS {
            assert_eq!(cwd(at), name("/dir"));
            assert_eq!(on(at, || world.read_file("file").unwrap()), b"below");
            assert_eq!(on(at, || world.fs.umask()), 0o100 + cpu as u32);
        }
    }
    let child = on(1, || world.fs.fork());
    assert_eq!(child.getcwd().unwrap(), name("/dir"));
    assert_eq!(child.umask(), 0o103);
    // No CPU keeps the mount busy for where the working directory was.
    unmount(&world, "/mnt").unwrap();
    assert!(is_gone(&world, &fs));

    let root = world.lookup("/dir").unwrap();
    on(2, || world.fs.chroot(&world.cred, root.clone()).unwrap());
    for at in 0..CPUS {
        assert_eq!(on(at, || world.read_file("/file").unwrap()), b"below");
        assert_eq!(cwd(at), name("/"));
    }
    let top = world.vfs.root();
    on(3, || world.fs.replace(&root, &top));
    for at in 0..CPUS {
        assert_eq!(on(at, || world.read_file("/dir/file").unwrap()), b"below");
    }
}

/// Walks of some threads go on while others change the working directory, the
/// mounts and the files there: each finds one of the states there were, and
/// nothing stays counted.
#[test]
fn threads_share_what_others_change() {
    const ROUNDS: usize = 3_000;
    let world = world();
    let files = [&b"below"[..], b"above"];
    let last = mount(&world);
    let is_over = AtomicBool::new(false);
    thread::scope(|scope| {
        for cpu in 0..CPUS {
            let (world, is_over) = (&world, &is_over);
            scope.spawn(move || {
                HERE.set(cpu);
                while !is_over.load(Ordering::Relaxed) {
                    let seen = world.read_file("file");
                    // The mount may be between two places.
                    assert!(seen.is_err() || files.contains(&&*seen.unwrap()));
                    assert_eq!(world.read_file("/dir/file").unwrap(), b"below");
                    let flags = AtFlags::AT_SYMLINK_NOFOLLOW;
                    let caller = world.caller();
                    if let Ok(path) = world.vfs.lookup(&caller, AT_FDCWD, b"/mnt/dir", flags) {
                        drop(path.clone());
                    }
                }
            });
        }
        for round in 0..ROUNDS {
            HERE.set(round % CPUS);
            let to = ["/dir", "/mnt/dir", "/"][round % 3];
            let _ = world.chdir(to);
            if round % 16 == 0 {
                let at = world.lookup("/mnt").unwrap();
                world.mounts.unmount(at, true).unwrap();
                mount(&world);
            }
            if round % 16 == 8 {
                for (from, to) in [("/mnt", "/other"), ("/other", "/mnt")] {
                    let (from, to) = (world.lookup(from).unwrap(), world.lookup(to).unwrap());
                    world.mounts.move_mount(&from, &to).unwrap();
                }
            }
        }
        is_over.store(true, Ordering::Relaxed);
    });
    world.chdir("/").unwrap();
    assert!(is_gone(&world, &last));
    unmount(&world, "/mnt").unwrap();
    assert_eq!(world.stat("/mnt").unwrap().dev, Dev::new(0, 1).encode());
}
