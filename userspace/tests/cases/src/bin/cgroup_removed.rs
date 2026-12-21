//! What still names a cgroup that is removed: a mount of its directory, a
//! reader of its files, and a process of it that nobody has waited for.

use std::fs;
use std::io::{Read, Seek};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use cases::groups::{spawn_in, Group};
use cases::identity::{isolated, must};
use cases::namespaces::*;
use cases::{fail, sys};

/// How long two sides race.
const RACE: Duration = Duration::from_millis(700);

fn main() {
    isolated(mounted);
    read();
    unwaited();
}

fn mounted() {
    let at = "/tmp/removed-group";
    must(unshare(CLONE_NEWNS), "a mount namespace");
    must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
    must(fs::create_dir_all(at), "a mount point");
    let group = Group::new("mounted", "");
    must(mount(&group.at(""), at, "", MS_BIND), "a bind mount");
    group.remove();
    if mount_at(at).is_none() {
        fail("the mount of the removed group is gone");
    }
}

/// Runs `reader` again and again beside `rounds`, which lasts for [`RACE`].
fn beside(reader: impl Fn() + Sync, mut rounds: impl FnMut()) {
    let over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !over.load(Ordering::Relaxed) {
                reader();
            }
        });
        let end = Instant::now() + RACE;
        while Instant::now() < end {
            rounds();
        }
        over.store(true, Ordering::Relaxed);
    });
}

fn read() {
    let above = Group::new("read", "+cpu +memory");
    above.set("cgroup.subtree_control", "+cpu +memory");
    let files = ["cpu.stat", "memory.current", "memory.stat", "memory.peak"];
    for file in files {
        let path = above.at(&format!("group/{file}"));
        beside(
            || {
                let _ = fs::read(&path);
            },
            || above.below("group").remove(),
        );
    }
}

fn unwaited() {
    let above = Group::new("unwaited", "");
    let zombie = AtomicI32::new(0);
    beside(
        || {
            let pid = zombie.load(Ordering::Relaxed);
            let Ok(mut file) = fs::File::open(format!("/proc/{pid}/cgroup")) else {
                return;
            };
            let mut text = String::new();
            while file.rewind().is_ok() && file.read_to_string(&mut text).is_ok() {
                text.clear();
            }
        },
        || {
            let group = above.below("group");
            let pid = spawn_in(&group, || 0);
            group.until_event("populated", 0);
            group.remove();
            zombie.store(pid, Ordering::Relaxed);
            std::thread::sleep(Duration::from_micros(200));
            sys::wait(pid);
        },
    );
}
