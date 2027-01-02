//! How much memory a change of many mounts takes besides that of the mounts:
//! one may come when the machine has hardly any left, as a process ends that
//! took it.

#[path = "all/common/mod.rs"]
mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use cred::{NsKind, UserNs};
use vfs::{MountFlags, MountNs, Path};

/// Counts what is allocated.
struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);

// SAFETY: the system's allocator does all of it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = NOW.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        MOST.fetch_max(now, Ordering::Relaxed);
        // SAFETY: the caller keeps the rules of the same function.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, start: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: as above.
        unsafe { System.dealloc(start, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

const MANY: usize = 50_000;

/// How many bytes `call` takes at most for each of [`MANY`] mounts, besides
/// what was there before it.
fn each_takes(call: impl FnOnce()) -> usize {
    let before = NOW.load(Ordering::Relaxed);
    MOST.store(before, Ordering::Relaxed);
    call();
    (MOST.load(Ordering::Relaxed) - before) / MANY
}

/// Alone in this file, as others would allocate, too.
#[test]
fn the_end_of_many_mounts_takes_little_memory() {
    let world = World::new();
    world.mkdir("/many").unwrap();
    let mounts = &world.mounts;
    let at = |path: &str| -> Path { world.lookup(path).unwrap() };
    let flags = MountFlags::default();
    mounts.mount(&at("/many"), world.tmpfs(2), flags).unwrap();
    for number in 0..MANY {
        let place = format!("/many/{number}");
        world.mkdir(&place).unwrap();
        mounts.bind(&at("/many"), &at(&place), false).unwrap();
    }
    let copy = || -> std::sync::Arc<MountNs> {
        let counted = UserNs::INITIAL.count(NsKind::Mount, 0).unwrap();
        let fs = world.fs.fork();
        mounts.copy(UserNs::INITIAL, 2, counted, &fs).unwrap()
    };
    let mut other = None;
    let copied = each_takes(|| other = Some(copy()));
    let ended = each_takes(|| drop(other));
    let unmounted = each_takes(|| mounts.unmount(at("/many"), true).unwrap());
    println!("a copy {copied}, its end {ended}, an unmount {unmounted}");
    assert!(ended <= 48 && unmounted <= 48, "{ended} and {unmounted}");
}
