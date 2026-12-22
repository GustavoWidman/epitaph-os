//! `memory.reclaim` of a group whose pages of files wait for the disk. A
//! removed file gives its pages back, and files that others removed do not
//! have the filesystem commit for each reclaim.

use std::fs::{self, File};
use std::io::Write;

use cases::groups::{spawn_in, Group};
use cases::identity::expect;
use cases::{fail, sys};
use disk::device;

const M: usize = 1 << 20;
const ROUNDS: usize = 12;
/// Rounds that a commit of the flusher's, every 5 seconds, may fall into.
const CHANCE: usize = 3;
const REMOVED: &str = "/group-reclaim-removed";

fn main() {
    let group = Group::new("reclaim", "+memory");
    removed(&group);
    others(&group);
}

fn create(path: &str) -> File {
    File::create(path).unwrap_or_else(|err| fail(format!("{path}: {err}")))
}

fn remove(path: &str) {
    fs::remove_file(path).unwrap_or_else(|err| fail(format!("removing {path}: {err}")));
}

/// Runs `work` in the group.
fn within(group: &Group, work: impl FnOnce()) {
    let child = spawn_in(group, || {
        work();
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "a writer");
}

fn write(file: &mut File, bytes: usize) {
    let written = file.write_all(&vec![5; bytes]);
    written.unwrap_or_else(|err| fail(format!("a write: {err}")));
}

/// Linux may find nothing to take, and says so.
fn reclaim(group: &Group, bytes: usize) {
    let _ = group.write("memory.reclaim", bytes);
}

/// The pages of a file that the group wrote, removed and closed.
fn removed(group: &Group) {
    within(group, || {
        let mut file = create(REMOVED);
        write(&mut file, 8 * M);
        remove(REMOVED);
    });
    reclaim(group, 8 * M);
    let left = group.number("memory.stat", "file ");
    expect(
        left < M as u64,
        true,
        &format!("{left} bytes left of a removed file"),
    );
}

/// The group writes a file, and somebody else removes an empty one that is
/// open. Each reclaim takes as much as was written, so that no clean pages are
/// left for the next.
fn others(group: &Group) {
    let disk = device::whole(device::of("/"));
    let path = |round| format!("/group-reclaim-{round}");
    let mut flushed = 0;
    for round in 0..ROUNDS {
        within(group, || write(&mut create(&path(round)), M));
        let file = create(REMOVED);
        remove(REMOVED);
        drop(file);
        let before = device::counters(disk).flushes;
        reclaim(group, M);
        flushed += usize::from(device::counters(disk).flushes != before);
    }
    (0..ROUNDS).for_each(|round| remove(&path(round)));
    println!("{flushed} of {ROUNDS} reclaims flushed the disk");
    if flushed > CHANCE {
        fail(format!("{flushed} of {ROUNDS} reclaims flushed the disk"));
    }
}
