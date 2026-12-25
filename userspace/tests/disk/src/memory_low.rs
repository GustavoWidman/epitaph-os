//! `memory.low` on a machine that runs short of memory: the cached files of
//! others go first. For a boot with little memory, most of which it uses.
//!
//! Sizes are checked with 4 MiB to spare, as every CPU charges some pages
//! ahead. The file is one hole, which fills the cache as any other does and
//! leaves the disk alone.

use std::fs::{self, File};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::Duration;

use cases::groups::{spawn_in, touch, Group};
use cases::identity::{expect, must};
use cases::namespaces::mount;
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;
use cases::{fail, sys};

const M: u64 = 1 << 20;
const SPARE: u64 = 4 * M;
const FILE: &str = "/memory-low";
/// What the protected group reads, all of which stays, and its `memory.low`.
const OWN: Range<u64> = 0..40 * M;
const LOW: u64 = 44 * M;
/// What the group beside it reads and how little of it is left in the end.
/// Without protection each would have the same part of its own left.
const OTHER: Range<u64> = 40 * M..100 * M;
const LEFT: u64 = 34 * M;
/// Where [`Generations`] has Linux's settings.
const SYS: &str = "/tmp/memory-low-sys";

fn main() {
    let dropped = fs::write("/proc/sys/vm/drop_caches", "3");
    dropped.unwrap_or_else(|err| fail(format!("drop_caches: {err}")));
    let file = File::create(FILE).and_then(|file| file.set_len(OTHER.end));
    file.unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    let own = Group::new("kept", "+memory");
    let other = Group::new("not_kept", "+memory");
    own.set("memory.low", LOW);
    let generations = (!is_epitaph()).then(Generations::leave);
    read(&own, OWN);
    read(&other, OTHER);
    press(&other);
    let (kept, left) = (has(&own), has(&other));
    drop(generations);
    let what = format!("{kept} of the one protected and {left} of the other");
    expect(left <= LEFT + SPARE, true, &what);
    expect(kept + SPARE >= OWN.end, true, &what);
    fs::remove_file(FILE).unwrap_or_else(|err| fail(format!("unlink: {err}")));
}

/// Reads `range` of the file in `group`, each page once. Read ahead, Linux has
/// many pages in one piece, which more than one read then goes to, so that it
/// counts as in use and stays while those of the group protected go.
fn read(group: &Group, range: Range<u64>) {
    const RANDOM: u64 = 1;
    let file = File::open(FILE).unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    let advice = [file.as_raw_fd() as u64, 0, 0, RANDOM];
    must(call(Sys::fadvise64, advice), "fadvise64");
    let mut piece = vec![1; 256 << 10];
    let child = spawn_in(group, || {
        let mut offsets = range.step_by(piece.len());
        i32::from(!offsets.all(|offset| file.read_exact_at(&mut piece, offset).is_ok()))
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "reading");
}

/// Linux without its reclaim by generations of pages, until this is dropped.
/// That one passes over a group with `memory.low` once and takes from it when
/// it meets it again, whatever others have, so that luck decides how much
/// stays. The other takes from it only when there is nothing else.
struct Generations(String);

impl Generations {
    const ENABLED: &str = "kernel/mm/lru_gen/enabled";

    fn leave() -> Generations {
        must(fs::create_dir_all(SYS), SYS);
        must(mount("sysfs", SYS, "sysfs", 0), "a mount of sysfs");
        let path = format!("{SYS}/{}", Generations::ENABLED);
        let before = must(fs::read_to_string(&path), &path);
        Generations::set("n");
        Generations(before)
    }

    fn set(how: &str) {
        let path = format!("{SYS}/{}", Generations::ENABLED);
        must(fs::write(&path, how), &path);
    }
}

impl Drop for Generations {
    fn drop(&mut self) {
        Generations::set(self.0.trim_end());
    }
}

fn has(group: &Group) -> u64 {
    group.number("memory.current", "")
}

/// Has a process use memory until `group` gave up a good part of its own:
/// nearly all that is free at once, and then a little at a time, as whoever
/// takes it faster than Linux frees some in the background looks for pages
/// itself, and `memory.low` gives way the first time it finds none.
fn press(group: &Group) {
    const AT_ONCE_BELOW: u64 = 24 * M;
    const STEP: u64 = M / 4;
    let first = (cases::memory::free() * 1024).saturating_sub(AT_ONCE_BELOW) / 4096 * 4096;
    let child = sys::spawn(|| {
        if first > 0 {
            touch(first);
        }
        for _ in 0..(AT_ONCE_BELOW + OTHER.end - OTHER.start) / STEP {
            if has(group) <= LEFT {
                break;
            }
            touch(STEP);
            thread::sleep(Duration::from_millis(1));
        }
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "using memory");
}
