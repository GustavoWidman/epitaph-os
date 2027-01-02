//! A commit and a checkpoint take their memory before they change anything.
//! Each allocation of some length fails in turn, and the transaction is as it
//! was. One that cannot fail ends the test, as it would end the kernel.

#[path = "all/rw/mod.rs"]
mod rw;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr;

use ext4::{Error, Filesystem, NodeKind};
use rw::{assert_clean, e2fsck_replay, ext4_image, mkfs, pattern, Mem, Model, Rig, WRITES};

const MIB: u64 = 1 << 20;
const ROOT: u32 = 2;
/// The nodes of trees and the counts of shared blocks are smaller. The kernel
/// has room for those.
const LONG: usize = 1024;
const LINKS: usize = 150;

thread_local! {
    /// How many long allocations there is memory for.
    static LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
}

struct Limited;

impl Limited {
    fn has_room(size: usize) -> bool {
        size < LONG
            || WRITES.get()
            || LEFT.with(|left| {
                let after = left.get().checked_sub(1);
                left.set(after.unwrap_or(0));
                after.is_some()
            })
    }
}

// SAFETY: all of it is the system's, or null.
unsafe impl GlobalAlloc for Limited {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match Limited::has_room(layout.size()) {
            // SAFETY: the caller's promise.
            true => unsafe { System.alloc(layout) },
            false => ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, start: *mut u8, layout: Layout) {
        // SAFETY: the caller's promise.
        unsafe { System.dealloc(start, layout) }
    }
}

#[global_allocator]
static MEMORY: Limited = Limited;

/// What `work` gives with memory for `count` long allocations.
fn with_room<T>(count: usize, work: impl FnOnce() -> T) -> T {
    LEFT.set(count);
    let done = work();
    LEFT.set(usize::MAX);
    done
}

/// What a commit that fails has to leave as it was.
fn state(fs: &Filesystem<Mem>) -> (Model, Option<u32>, Option<u32>, ext4::Stats) {
    let sequences = (fs.running_sequence(), fs.committed_sequence());
    (Model::read(fs), sequences.0, sequences.1, fs.stats())
}

/// How many tries of a commit failed.
struct Refused {
    /// With the log as it was.
    first: usize,
    /// After a checkpoint that made room in the log.
    after_checkpoint: usize,
}

/// Commits with memory for one more long allocation at each try.
fn commit_in_the_end(rig: &mut Rig) -> Refused {
    let before = state(&rig.fs);
    let logged = rig.fs.checkpoint_blocks();
    let mut refused = Refused {
        first: 0,
        after_checkpoint: 0,
    };
    for count in 0.. {
        let events = rig.dev.events.borrow().len();
        match with_room(count, || rig.fs.prepare_commit()) {
            Ok(commit) => {
                let commit = commit.expect("a transaction");
                let written = commit.write(&rig.dev);
                // It takes back what it has.
                with_room(0, || rig.fs.finish_commit(commit, written)).unwrap();
                assert_eq!(Model::read(&rig.fs).nodes, rig.model.nodes);
                return refused;
            }
            Err(err) => assert_eq!(err, Error::NoMemory, "with {count}"),
        }
        match rig.fs.checkpoint_blocks() == logged {
            true => {
                assert_eq!(rig.dev.events.borrow().len(), events, "it wrote");
                refused.first += 1;
            }
            false => {
                assert_eq!(rig.fs.checkpoint_blocks(), 0, "half a checkpoint");
                refused.after_checkpoint += 1;
            }
        }
        assert!(state(&rig.fs) == before, "it changed something at {count}");
    }
    unreachable!()
}

/// A directory with many entries and files, and links whose blocks begin with
/// the journal's magic number.
fn fill(rig: &mut Rig, name: &[u8]) -> u32 {
    let dir = rig.create(ROOT, name, NodeKind::Directory).unwrap();
    let mut target = 0xC03B_3998u32.to_be_bytes().to_vec();
    target.resize(200, b'x');
    for i in 0..LINKS {
        let name = format!("{i:0>200}");
        rig.create(dir, name.as_bytes(), NodeKind::Symlink(&target))
            .unwrap();
    }
    for i in 0..10 {
        let ino = rig.create(dir, format!("f{i}").as_bytes(), NodeKind::Regular);
        rig.write(ino.unwrap(), 0, &pattern(i, 9000)).unwrap();
    }
    dir
}

/// Removes what [`fill`] made, so that the blocks of the directory and the
/// links are freed.
fn clear(rig: &mut Rig, dir: u32, name: &[u8]) {
    for i in 0..LINKS {
        rig.unlink(dir, format!("{i:0>200}").as_bytes()).unwrap();
    }
    for i in 0..10 {
        rig.unlink(dir, format!("f{i}").as_bytes()).unwrap();
    }
    rig.rmdir(ROOT, name).unwrap();
}

#[test]
fn a_commit_without_memory_leaves_the_transaction() {
    let mut rig = Rig::mount(ext4_image(64 * MIB, &[]));
    let old = fill(&mut rig, b"old");
    // A copy of each link's block, whose first word the log changes.
    assert!(commit_in_the_end(&mut rig).first > LINKS);
    fill(&mut rig, b"new");
    clear(&mut rig, old, b"old");
    // This one revokes the blocks of the first.
    assert!(commit_in_the_end(&mut rig).first > LINKS);

    let image = rig.dev.bytes();
    let replayed = e2fsck_replay(&image);
    assert_clean(&replayed);
    let mounted = Rig::mount(replayed);
    assert_eq!(mounted.model.nodes, rig.model.nodes);
    // What this crate replays is the same.
    assert_eq!(Rig::mount(image).model.nodes, rig.model.nodes);
}

/// A log without room for the commit is emptied first. That needs memory of its
/// own, and the commit may still fail after it.
#[test]
fn a_commit_that_makes_room_in_the_log_does_too() {
    let mut rig = Rig::mount(ext4_image(64 * MIB, &["-J", "size=4"]));
    let refused = (0..20).find_map(|round| {
        fill(&mut rig, format!("dir{round}").as_bytes());
        if !rig.fs.needs_checkpoint() {
            rig.commit();
            return None;
        }
        let refused = commit_in_the_end(&mut rig);
        (refused.after_checkpoint > 0).then_some(refused)
    });
    let refused = refused.expect("a commit that finds no room");
    assert!(refused.first > 0);
    assert!(refused.after_checkpoint > LINKS);

    let image = rig.dev.bytes();
    let replayed = e2fsck_replay(&image);
    assert_clean(&replayed);
    assert_eq!(Rig::mount(replayed).model.nodes, rig.model.nodes);
    assert_eq!(Rig::mount(image).model.nodes, rig.model.nodes);
}

#[test]
fn a_commit_without_a_journal_does_too() {
    let features = "none,ext_attr,dir_index,filetype,extent,64bit,sparse_super,metadata_csum";
    let mut rig = Rig::mount(mkfs(64 * MIB, &["-b", "4096", "-I", "256", "-O", features]));
    let old = fill(&mut rig, b"old");
    assert!(commit_in_the_end(&mut rig).first > 0);
    fill(&mut rig, b"new");
    clear(&mut rig, old, b"old");
    assert!(commit_in_the_end(&mut rig).first > 0);
    rig.fs.unmount().unwrap();
    assert_clean(&rig.dev.bytes());
}

#[test]
fn a_checkpoint_without_memory_leaves_the_log() {
    let mut rig = Rig::mount(ext4_image(64 * MIB, &[]));
    fill(&mut rig, b"dir");
    rig.commit();
    let blocks = rig.fs.checkpoint_blocks();
    let checkpoint = (0..).find_map(|count| {
        let prepared = with_room(count, || rig.fs.prepare_checkpoint());
        assert_eq!(rig.fs.checkpoint_blocks(), blocks);
        match prepared {
            Ok(checkpoint) => Some((count, checkpoint.expect("a full log"))),
            Err(err) => {
                assert_eq!(err, Error::NoMemory);
                None
            }
        }
    });
    let (refused, checkpoint) = checkpoint.unwrap();
    assert!(refused > 0);
    let written = checkpoint.write(&rig.dev);
    with_room(0, || rig.fs.finish_checkpoint(checkpoint, written)).unwrap();
    assert_eq!(rig.fs.checkpoint_blocks(), 0);
    rig.fs.unmount().unwrap();
    assert_clean(&rig.dev.bytes());
}
