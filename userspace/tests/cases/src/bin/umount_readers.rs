//! Nobody who reads the table of mounts keeps a mount busy, however long the
//! table is and wherever the mount was when they began.

use std::fs;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::Duration;

use cases::namespaces::{inside, mount, must, umount};
use cases::raw::{call, Sys, ENOENT};

const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;

/// The mounts in a long table, which takes longer to read than a few changes
/// of it.
const MANY: usize = 2000;
/// The peers of a mount, and the slaves that hear from them.
const PEERS: usize = 50;
/// The directories between a mount and the one on it, which a name goes
/// through.
const DEPTH: usize = 1000;

const HERE: &str = "/tmp/umount_readers";

fn main() {
    inside(0, || {
        must(fs::create_dir_all(HERE), "mkdir");
        must(mount("tmpfs", HERE, "tmpfs", 0), "a place for the test");
        for name in ["one", "other", "shared", "tree"] {
            must(fs::create_dir(at(name)), "mkdir");
        }
        let deep = "/d".repeat(DEPTH);
        must(fs::create_dir_all(at("tree") + &deep), "mkdir");
        beside_both(200, "one below another", || {
            must(mount(&at("tree"), &at("one"), "", MS_BIND), "a bind mount");
            let top = at("one") + &deep;
            must(mount("tmpfs", &top, "tmpfs", 0), "a mount on it");
            must(umount(&top, 0), "umount of the one on it");
        });

        must(mount("tmpfs", &at("shared"), "tmpfs", 0), "a mount");
        must(mount("", &at("shared"), "", MS_SHARED), "to share it");
        for number in 0..PEERS {
            another(&format!("peer{number}"));
            let slave = another(&format!("slave{number}"));
            must(mount("", &slave, "", MS_SLAVE), "a slave");
        }
        beside_both(200, "a master", || {
            must(mount(&at("shared"), &at("one"), "", MS_BIND), "a peer");
        });

        for number in 0..MANY {
            another(&number.to_string());
        }
        beside("mountinfo", read_table, 20, "one that moved", || {
            must(mount("tmpfs", &at("other"), "tmpfs", 0), "a mount");
            // Time for a read to begin in.
            thread::sleep(Duration::from_millis(1));
            must(mount(&at("other"), &at("one"), "", MS_MOVE), "a move");
        });
    });
    let _ = fs::remove_dir(HERE);
}

fn at(name: &str) -> String {
    format!("{HERE}/{name}")
}

/// One more mount of what is shared.
fn another(name: &str) -> String {
    let place = at(name);
    must(fs::create_dir(&place), "mkdir");
    must(mount(&at("shared"), &place, "", MS_BIND), "another mount");
    place
}

fn beside_both(times: u32, which: &str, make: impl Fn()) {
    beside("mountinfo", read_table, times, which, &make);
    beside("statmount", look_at_last, times, which, &make);
}

/// Has `make` put a mount on `one` and unmounts it, again and again, while
/// another thread does `read` so many times.
fn beside(reader: &str, read: fn(), times: u32, which: &str, make: impl Fn()) {
    let done = AtomicU32::new(0);
    thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..times {
                read();
                done.fetch_add(1, Ordering::Relaxed);
            }
        });
        while done.load(Ordering::Relaxed) < times {
            make();
            let what = format!("umount of {which} beside {reader}");
            must(umount(&at("one"), 0), &what);
        }
    });
}

fn read_table() {
    must(fs::read("/proc/self/mountinfo"), "mountinfo");
}

/// Asks for all that `statmount` says about the mounts that came last.
fn look_at_last() {
    const ALL: u64 = 0x7fff;
    const ROOT: u64 = u64::MAX;
    const REVERSE: u64 = 1;
    let (mut ids, mut said) = ([0_u64; 4], [0_u64; 1024]);
    let request = [24, ROOT, 0];
    let room = [ids.as_mut_ptr() as u64, ids.len() as u64];
    let count = call(
        Sys::listmount,
        [request.as_ptr() as u64, room[0], room[1], REVERSE],
    );
    for &id in &ids[..must(count, "listmount") as usize] {
        let request = [24, id, ALL];
        let room = [said.as_mut_ptr() as u64, size_of_val(&said) as u64];
        match call(
            Sys::statmount,
            [request.as_ptr() as u64, room[0], room[1], 0],
        ) {
            // It may be gone by now.
            Ok(_) | Err(ENOENT) => {}
            Err(errno) => must(Err(errno), "statmount"),
        }
    }
}
