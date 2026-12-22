//! Many watches of one instance: all of them are shown, all hear that their
//! filesystem goes, and all are given back when the instance is closed.

use std::fs;

use cases::identity::{expect, must};
use cases::ipc::with_limit;
use cases::namespaces::{inside, mount, umount};
use cases::watches::*;

const PLACE: &str = "/tmp/inotify_many";
const MANY: usize = 1000;
const ENOSPC: i32 = 28;

fn file(at: usize) -> String {
    format!("{PLACE}/{at}")
}

fn watch_all() -> (Inotify, Vec<i32>) {
    let notify = Inotify::open();
    let watches = (0..MANY).map(|at| notify.add(&file(at), IN_ALL_EVENTS));
    let watches = watches.collect();
    (notify, watches)
}

fn main() {
    must(fs::create_dir_all(PLACE), PLACE);
    inside(0, || {
        must(mount("tmpfs", PLACE, "tmpfs", 0), "a mount");
        for at in 0..MANY {
            must(fs::write(file(at), ""), "a file");
        }
        with_limit("fs/inotify/max_user_watches", &MANY.to_string(), many);
    });
    must(fs::remove_dir(PLACE), PLACE);
}

fn many() {
    let (notify, watches) = watch_all();
    let info = format!("/proc/self/fdinfo/{}", notify.fd);
    let info = must(fs::read_to_string(info), "fdinfo");
    let shown = info.lines().filter_map(|line| {
        let wd = line.strip_prefix("inotify wd:")?.split(' ').next()?;
        i32::from_str_radix(wd, 16).ok()
    });
    let newest_first: Vec<i32> = watches.iter().rev().copied().collect();
    expect(shown.collect(), newest_first, "the watches in fdinfo");
    let one_more = notify.try_add(PLACE, IN_OPEN);
    expect(one_more, Err(ENOSPC), "one watch too many");
    drop(notify);

    // The limit leaves room for these only if the others are gone.
    let (notify, watches) = watch_all();
    must(fs::read(file(7)), "a file");
    must(fs::write(file(9), "x"), "a file");
    let seen = notify.events();
    let heard = |at: usize| {
        let events = seen.iter().filter(|event| event.wd == watches[at]);
        events.fold(0, |all, event| all | event.mask)
    };
    expect(heard(7) & IN_OPEN, IN_OPEN, "a file that was read");
    expect(heard(9) & IN_MODIFY, IN_MODIFY, "a file that was written");
    expect(heard(8), 0, "a file that nobody used");

    must(umount(PLACE, 0), "umount");
    let mut left = watches;
    let events = notify.events();
    expect(events.len(), 2 * MANY, "what tells of the end");
    for pair in events.chunks(2) {
        expect(pair[0].mask, IN_UNMOUNT, "that the filesystem goes");
        expect(pair[1].mask, IN_IGNORED, "that the watch does");
        expect(pair[0].wd, pair[1].wd, "whose");
        left.retain(|&wd| wd != pair[0].wd);
    }
    expect(left, vec![], "watches that heard nothing");
}
