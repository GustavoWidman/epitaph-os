//! Somebody changes the upper directory itself while others change it through
//! the overlay. What the overlay shows then is anybody's guess, but the layer
//! stays whole: no file gets a name in a directory that is gone.

use crate::common;

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Barrier,
};
use std::thread;

use abi::Errno;
use common::{
    mkdirs, mount,
    world::sleep::{sleep_as_tasks_do, until},
    World,
};
use vfs::RENAME_EXCHANGE;

/// What came of a change.
type Changed = Result<(), Errno>;

fn world() -> World {
    sleep_as_tasks_do();
    let world = World::new();
    mkdirs(&world, &["/l", "/u", "/w", "/m"]);
    mount(&world, "/m", "lowerdir=/l,upperdir=/u,workdir=/w").unwrap();
    world
}

#[test]
fn a_directory_that_goes_gets_no_file_from_the_overlay() {
    let world = world();
    world.write_file("/m/file", b"");
    let makes: [fn(&World, &str) -> Changed; 3] = [
        |world, new| world.mkdir(new),
        |world, new| world.link("/m/file", new),
        |world, new| world.rename("/m/moves", new, 0),
    ];
    for round in 0..6000 {
        // The overlay may know a name for longer than it is there.
        let dir = format!("dir-{round}");
        world.mkdir(&format!("/m/{dir}")).unwrap();
        world.write_file("/m/moves", b"");
        let make = makes[round % makes.len()];
        let barrier = Barrier::new(2);
        let (made, removed) = thread::scope(|scope| {
            let made = scope.spawn(|| {
                barrier.wait();
                make(&world, &format!("/m/{dir}/new"))
            });
            barrier.wait();
            // The calls take different times to get to the directory.
            for _ in 0..round % 97 * 16 {
                std::hint::spin_loop();
            }
            let removed = world.rmdir(&format!("/u/{dir}"));
            (made.join().unwrap(), removed)
        });
        assert_ne!(made.is_ok(), removed.is_ok(), "{made:?}, {removed:?}");
        if made.is_ok() {
            world.stat(&format!("/u/{dir}/new")).unwrap();
        }
    }
}

/// Changes through the overlay, in it from the side, and in the work
/// directory below, which each need two or three directories.
#[test]
fn nobody_waits_for_good() {
    const THREADS: usize = 4;
    const ROUNDS: usize = 5000;
    let world = Arc::new(world());
    mkdirs(&world, &["/m/a", "/m/b", "/m/a/x"]);
    let calls: [fn(&World) -> Changed; 9] = [
        |world| world.rename("/m/a/x", "/m/b/x", 0),
        |world| world.rename("/u/b/x", "/u/a/x", 0),
        |world| world.rename("/u/a", "/u/b", RENAME_EXCHANGE),
        |world| world.rename("/m/a", "/m/b", RENAME_EXCHANGE),
        |world| world.rmdir("/m/a/x"),
        |world| world.rmdir("/u/b/x"),
        |world| world.mkdir("/m/b/x"),
        |world| world.mkdir("/u/a/x"),
        |world| world.mkdir("/u/a/x/y"),
    ];
    let ended = Arc::new(AtomicUsize::new(0));
    for thread in 0..THREADS {
        let (world, ended) = (world.clone(), ended.clone());
        thread::spawn(move || {
            for round in 0..ROUNDS {
                let _ = calls[(round * (2 * thread + 1) + round / 7) % calls.len()](&world);
            }
            ended.fetch_add(1, Ordering::SeqCst);
        });
    }
    until(|| ended.load(Ordering::SeqCst) == THREADS);
}
