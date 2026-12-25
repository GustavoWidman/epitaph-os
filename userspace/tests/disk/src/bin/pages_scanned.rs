//! What a group's `memory.stat` tells of reclaim, by which programs such as
//! `systemd-oomd` see that it is short of memory: a group that reads more of
//! a disk than it may keep in memory.

use std::fs::{self, File};
use std::io::Read;

use cases::groups::{spawn_in, Group};
use cases::identity::{expect, must};
use cases::supervise::until;
use cases::turns::is_epitaph;
use cases::{fail, sys};
use disk::RANDOM_PATH;

const M: u64 = 1 << 20;
const LIMIT: u64 = 16 * M;
const LENGTH: u64 = 40 * M;
/// The pages of the file that cannot stay.
const LEAST: u64 = (LENGTH - LIMIT) / 4096;

fn main() {
    must(
        fs::write("/proc/sys/vm/drop_caches", "3").map_err(|_| 0),
        "drop_caches",
    );
    let above = Group::new("scanned", "+memory");
    above.set("cgroup.subtree_control", "+memory");
    let group = above.below("reader");
    let other = above.below("other");
    group.set("memory.max", LIMIT);
    let [scanned, taken] = machine();

    let mut last = Reclaim::of(&group);
    for _ in 0..3 {
        let child = spawn_in(&group, || {
            read(&group);
            0
        });
        expect(sys::exit_code(sys::wait(child)), Some(0), "the reader");
        let now = Reclaim::of(&group);
        now.follows(&last);
        expect(
            now.taken >= last.taken + LEAST,
            true,
            &format!("of {} pages, {last:?} then {now:?}", LENGTH / 4096),
        );
        last = now;
    }
    println!("{last:?}");
    let of = |name| group.number("memory.stat", name);
    expect(
        of("pgscan_direct ") > 0 && of("pgsteal_direct ") > 0,
        true,
        "whoever is short takes the pages itself",
    );

    // It is the group whose pages they are that they count for, and those above.
    let above_has = || Reclaim::of(&above).has(&last);
    until("the group above has its share", above_has);
    let idle = Reclaim::of(&other);
    expect((idle.scanned, idle.taken), (0, 0), "a group beside it");
    let more = || {
        let [scanned_now, taken_now] = machine();
        [scanned_now - scanned, taken_now - taken]
    };
    let enough = |of_all: [u64; 2]| of_all[0] >= last.scanned && of_all[1] >= last.taken;
    if !is_epitaph() {
        // Each CPU of Linux keeps some of what it counts to itself for up to
        // a second before `/proc/vmstat` has it.
        until("/proc/vmstat has the group's share", || enough(more()));
    }
    let of_all = more();
    expect(
        enough(of_all),
        true,
        &format!("/proc/vmstat has {of_all:?} more, the group {last:?}"),
    );

    let asked = ["pgscan_proactive ", "pgsteal_proactive "];
    let before = asked.map(of);
    group.set("memory.reclaim", "4M");
    let after = asked.map(of);
    expect(
        after[0] > before[0] && after[1] >= before[1] + 4 * M / 4096 / 2,
        true,
        &format!("memory.reclaim: {before:?} then {after:?}"),
    );
}

/// What `memory.stat` has of the pages that reclaim looked at, and of those
/// that went.
#[derive(Debug)]
struct Reclaim {
    scanned: u64,
    taken: u64,
}

impl Reclaim {
    fn of(group: &Group) -> Reclaim {
        let text = group.read("memory.stat");
        let of = |name: &str| {
            let mut lines = text.lines().filter_map(|line| line.split_once(' '));
            let found = lines.find(|(key, _)| *key == name);
            found
                .and_then(|(_, value)| value.parse::<u64>().ok())
                .unwrap_or_else(|| fail(format!("no {name} in {text:?}")))
        };
        for name in ["pgscan", "pgsteal"] {
            let parts = ["kswapd", "direct", "proactive"].map(|by| of(&format!("{name}_{by}")));
            let sum = parts.iter().sum::<u64>();
            expect(sum <= of(name), true, &format!("{name} and {parts:?}"));
        }
        let all = Reclaim {
            scanned: of("pgscan"),
            taken: of("pgsteal"),
        };
        expect(all.scanned >= all.taken, true, &format!("{all:?}"));
        all
    }

    fn has(&self, other: &Reclaim) -> bool {
        self.scanned >= other.scanned && self.taken >= other.taken
    }

    fn follows(&self, before: &Reclaim) {
        expect(self.has(before), true, &format!("{before:?}, {self:?}"));
    }
}

/// The same of the whole machine.
fn machine() -> [u64; 2] {
    let text = must(
        fs::read_to_string("/proc/vmstat").map_err(|_| 0),
        "read /proc/vmstat",
    );
    let of = |name: String| {
        let mut lines = text.lines();
        lines
            .find_map(|line| line.strip_prefix(&name)?.trim().parse::<u64>().ok())
            .unwrap_or_else(|| fail(format!("no {name:?} in /proc/vmstat")))
    };
    ["pgscan", "pgsteal"].map(|name| of(format!("{name}_anon ")) + of(format!("{name}_file ")))
}

/// Reads the file, and what the group's numbers say meanwhile.
fn read(group: &Group) {
    let mut file =
        File::open(RANDOM_PATH).unwrap_or_else(|err| fail(format!("{RANDOM_PATH}: {err}")));
    let mut piece = vec![0; M as usize];
    let mut last = Reclaim::of(group);
    for _ in 0..LENGTH / M {
        if let Err(err) = file.read_exact(&mut piece) {
            fail(format!("read {RANDOM_PATH}: {err}"));
        }
        let now = Reclaim::of(group);
        now.follows(&last);
        last = now;
    }
}
