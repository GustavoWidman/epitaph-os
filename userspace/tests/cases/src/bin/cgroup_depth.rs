//! Groups a thousand deep, which is more than a call for each would leave
//! room for on a kernel stack: processes run in the deepest, and memory
//! stays charged to it after it is gone.

use std::env::set_current_dir;
use std::fs;

use cases::cputime::compute;
use cases::groups::{fill, memfd, spawn_in, Group};
use cases::identity::{expect, must};
use cases::sys;

const DEPTH: usize = 1000;

/// Goes to a directory.
fn go(to: &str) {
    must(set_current_dir(to), to);
}

fn main() {
    let top = Group::new("depth", "+cpu +memory");
    go(&top.at(""));
    // Each is made and removed from the one above it. By its whole path, most
    // of the time would go to the thousand steps to each.
    let mut groups = Vec::new();
    while groups.len() + 1 < DEPTH {
        if !groups.is_empty() {
            go("d");
        }
        let controllers = "cgroup.subtree_control";
        must(fs::write(controllers, "+cpu +memory"), controllers);
        groups.push(Group::here("d"));
    }
    let deepest = groups.last().expect("a group");
    // More than there are CPUs, so that some wait for one.
    let file = memfd();
    let children: Vec<_> = (0..8)
        .map(|number| {
            spawn_in(deepest, || {
                compute(std::time::Duration::from_millis(5));
                let written = if number == 0 {
                    fill(&file, 64 << 10)
                } else {
                    Ok(())
                };
                written.map_or(1, |()| 0)
            })
        })
        .collect();
    for child in children {
        expect(sys::exit_code(sys::wait(child)), Some(0), "a process");
    }
    while let Some(group) = groups.pop() {
        drop(group);
        go("..");
    }
    drop(top);
    // The last of its pages takes the accounts of all of them along.
    drop(file);
}
