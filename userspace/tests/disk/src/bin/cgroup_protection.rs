//! `memory.min` and `memory.low`: whose cached files stay when the group
//! above is full. `/libexec/memory_low` has the machine run short instead.
//!
//! Sizes are checked with 4 MiB to spare, as every CPU charges some pages
//! ahead and Linux looks at a group again only every so many. While a group
//! is full, nobody in it opens a file or prints. The file is one hole, which
//! fills the cache as any other does and leaves the disk alone.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;

use cases::groups::{spawn_in, Group};
use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys};
use cases::{fail, sys};

const M: u64 = 1 << 20;
const SPARE: u64 = 4 * M;
const FILE: &str = "/cgroup-protection";
/// What the protected group reads, and what the one beside it does.
const OWN: std::ops::Range<u64> = 0..40 * M;
const OTHER: std::ops::Range<u64> = 40 * M..100 * M;

const MS_REMOUNT: u64 = 32;

fn main() {
    let file = File::create(FILE).and_then(|file| file.set_len(OTHER.end));
    file.unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    let above = Group::new("protection", "+memory");
    above.set("cgroup.subtree_control", "+memory");
    beside_another(&above);
    with_nothing_else(&above);
    of_a_group_below(&above);
    must(fs::remove_file(FILE).map_err(|_| 0), "unlink");
}

/// Reads `range` of a file in `group`, and returns how that ended.
fn read_in(group: &Group, range: std::ops::Range<u64>) -> i32 {
    let file = File::open(FILE).unwrap_or_else(|err| fail(format!("{FILE}: {err}")));
    let mut piece = vec![1; 256 << 10];
    let child = spawn_in(group, || {
        for offset in range.step_by(piece.len()) {
            if file.read_exact_at(&mut piece, offset).is_err() {
                return 1;
            }
        }
        0
    });
    sys::wait(child)
}

fn reads(group: &Group, range: std::ops::Range<u64>) {
    expect(sys::exit_code(read_in(group, range)), Some(0), "reading");
}

fn forget_files() {
    must(
        fs::write("/proc/sys/vm/drop_caches", "3").map_err(|_| 0),
        "drop_caches",
    );
}

fn has(group: &Group) -> u64 {
    group.number("memory.current", "")
}

fn event(group: &Group, key: &str) -> u64 {
    group.number("memory.events", &format!("{key} "))
}

fn at_least(group: &Group, bytes: u64, what: &str) {
    let now = has(group);
    expect(now + SPARE >= bytes, true, &format!("{what}: {now} left"));
}

fn at_most(group: &Group, bytes: u64, what: &str) {
    let now = has(group);
    expect(now <= bytes + SPARE, true, &format!("{what}: {now} left"));
}

/// A group keeps what it protects while one beside it reads.
fn beside_another(above: &Group) {
    let (own, other) = (above.below("own"), above.below("other"));
    above.set("memory.max", 48 * M);
    for file in ["memory.low", "memory.min"] {
        forget_files();
        own.set(file, 28 * M);
        reads(&own, OWN);
        for _ in 0..3 {
            reads(&other, OTHER);
        }
        at_least(&own, 28 * M, file);
        at_most(&other, 20 * M, &format!("the one beside {file}"));
        own.set(file, 0);
        for _ in 0..10 {
            if has(&own) > 16 * M {
                reads(&other, OTHER);
            }
        }
        at_most(&own, 16 * M, "without protection");
    }
    expect(
        [event(&own, "low"), event(above, "oom")],
        [0; 2],
        "low and oom",
    );
}

/// `memory.low` gives way when nothing else is left, which is counted, and
/// `memory.min` does not: a process ends instead.
fn with_nothing_else(above: &Group) {
    let own = above.below("alone");
    forget_files();
    above.set("memory.max", 20 * M);
    own.set("memory.low", 64 * M);
    reads(&own, OWN);
    let counts = ["low", "oom"].map(|key| event(&own, key) > 0);
    expect(counts, [true, false], "low gives way");
    expect(event(above, "low") > 0, true, "low above");

    forget_files();
    own.set("memory.low", 0);
    own.set("memory.min", 64 * M);
    let status = read_in(&own, OWN);
    expect(sys::term_signal(status), Some(9), "min does not");
    at_least(&own, 20 * M, "what min protects");
    expect(event(above, "oom_kill"), 1, "who ended");
    own.set("memory.min", 0);
    reads(&own, OWN);
}

/// With `memory_recursiveprot` a group is protected by what the one above it
/// has, and else only by a claim of its own.
fn of_a_group_below(above: &Group) {
    let (own, other) = (above.below("outer"), above.below("beside"));
    own.set("cgroup.subtree_control", "+memory");
    let inner = own.below("inner");
    above.set("memory.max", 48 * M);
    own.set("memory.low", 28 * M);
    for recursive in [true, false] {
        remount(if recursive {
            "memory_recursiveprot"
        } else {
            ""
        });
        forget_files();
        reads(&inner, OWN);
        for _ in 0..3 {
            reads(&other, OTHER);
        }
        match recursive {
            true => at_least(&inner, 28 * M, "a group below"),
            false => {
                for _ in 0..10 {
                    if has(&inner) > 16 * M {
                        reads(&other, OTHER);
                    }
                }
                at_most(&inner, 16 * M, "a group below, for itself");
            }
        }
    }
}

fn remount(options: &str) {
    let (none, root, options) = (text("none"), text(&Group::root().at("")), text(options));
    let args = [at(&none), at(&root), 0, MS_REMOUNT, at(&options)];
    must(call(Sys::mount, args), "options");
}
