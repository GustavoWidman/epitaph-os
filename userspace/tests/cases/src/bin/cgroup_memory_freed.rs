//! The memory of a process that ended at the limit of its group is free for
//! the others in the group.

use std::fs;

use cases::groups::{spawn_in, touch, Group};
use cases::identity::expect;
use cases::memory::{Region, MAP_PRIVATE};
use cases::supervise::end_with_parent;
use cases::sys;
use cases::turns::is_epitaph;

const M: u64 = 1 << 20;

/// The end of one process is enough: its parent, which uses little, finds
/// room as soon as it knows, also while others go over the memory of every
/// process, as cutting a file short does. Linux ends the parent, too, now and
/// then, so a few rounds there show that the test itself works.
fn main() {
    let rounds = if is_epitaph() { 300 } else { 30 };
    let group = Group::new("freed", "+memory");
    group.set("memory.max", 8 * M);
    let paths = [0, 1, 2].map(|i| format!("/cut-short-{i}"));
    let others = paths.each_ref().map(|path| {
        sys::spawn(|| {
            end_with_parent();
            let file = fs::File::create(path).expect("a file");
            loop {
                file.set_len(8192).expect("more of a file");
                file.set_len(0).expect("less of a file");
            }
        })
    });
    let parent = spawn_in(&group, || {
        for _ in 0..rounds {
            let child = sys::spawn(|| {
                touch(16 * M);
                0
            });
            if sys::term_signal(sys::wait(child)) != Some(9) {
                return 1;
            }
            let own = Region::anonymous(256, MAP_PRIVATE);
            (0..own.pages).for_each(|page| own.set(page, 1));
        }
        0
    });
    let status = sys::wait(parent);
    for (other, path) in others.into_iter().zip(&paths) {
        // SAFETY: kill only sends a signal, to a child not waited for yet.
        unsafe { sys::kill(other, sys::SIGKILL) };
        sys::wait(other);
        let _ = fs::remove_file(path);
    }
    if !is_epitaph() && sys::term_signal(status) == Some(9) {
        return;
    }
    let exit = sys::exit_code(status);
    expect(exit, Some(0), "the parent of processes past the limit");
}
