//! Groups a thousand deep, which is more than a call for each would leave
//! room for on a kernel stack: processes run in the deepest, and memory
//! stays charged to it after it is gone.

use cases::cputime::compute;
use cases::groups::{fill, memfd, spawn_in, Group};
use cases::identity::expect;
use cases::sys;

const DEPTH: usize = 1000;

fn main() {
    let mut groups = vec![Group::new("depth", "+cpu +memory")];
    while groups.len() < DEPTH {
        let above = &groups[groups.len() - 1];
        above.set("cgroup.subtree_control", "+cpu +memory");
        groups.push(above.below("d"));
    }
    let deepest = &groups[DEPTH - 1];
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
    while groups.pop().is_some() {}
    // The last of its pages takes the accounts of all of them along.
    drop(file);
}
