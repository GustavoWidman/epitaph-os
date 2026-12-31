//! `/proc/self/smaps` says how much of each mapping is in memory, and whose
//! it is.

use std::ffi::c_int;
use std::io::{Read, Write};

use cases::memory::*;
use cases::{fail, sys};

const MADV_RANDOM: c_int = 1;
const MADV_DONTFORK: c_int = 10;
const MADV_DONTDUMP: c_int = 16;

const FIELDS: [&str; 9] = [
    "Size",
    "Rss",
    "Pss",
    "Shared_Clean",
    "Shared_Dirty",
    "Private_Clean",
    "Private_Dirty",
    "Anonymous",
    "Locked",
];

fn main() {
    let guard = || Region::map(1, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1);
    // Nothing next to it joins it.
    let _before = guard();
    let own = Region::anonymous(8, MAP_PRIVATE);
    let _after = guard();
    check(
        "untouched",
        own.smaps(FIELDS).0,
        [32, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    own.get(7);
    let read = own.smaps(FIELDS).0;
    check("only read", read, [32, 0, 0, 0, 0, 0, 0, 0, 0]);
    (0..4).for_each(|page| own.set(page, 1));
    let stored = [32, 16, 16, 0, 0, 0, 16, 16, 0];
    check("half stored to", own.smaps(FIELDS).0, stored);

    // With a child that has the same pages.
    let (mut reader, mut writer) = std::io::pipe().expect("a pipe");
    let child = sys::spawn(|| {
        let numbers = own.smaps(FIELDS).0;
        c_int::from(writer.write_all(format!("{numbers:?}").as_bytes()).is_err())
    });
    drop(writer);
    let mut theirs = String::new();
    let read = reader.read_to_string(&mut theirs);
    let halves = [32, 16, 8, 0, 16, 0, 0, 16, 0];
    check(
        "in a child",
        (read.is_ok(), theirs),
        (true, format!("{halves:?}")),
    );
    sys::wait(child);
    check("alone again", own.smaps(FIELDS).0, stored);

    let common = Region::anonymous(2, MAP_SHARED);
    common.set(0, 1);
    let (numbers, flags) = common.smaps(FIELDS);
    let one = [8, 4, 4, 0, 0, 0, 4, 0, 0];
    check("shared memory", numbers, one);
    check("its flags", flags.starts_with("rd wr sh mr mw me ms"), true);

    // A pipe that has the pages maps none of them.
    let (_reader, writer) = std::io::pipe().expect("a pipe");
    let lent = [(own.at as u64, 4 * PAGE as u64), (common.at as u64, 1)];
    let len = 4 * PAGE as u64 + 1;
    check("vmsplice", vmsplice(&writer, &lent, 0), Ok(len));
    check("in a pipe", own.smaps(FIELDS).0, stored);
    check("shared in a pipe", common.smaps(FIELDS).0, one);

    for advice in [MADV_RANDOM, MADV_DONTFORK, MADV_DONTDUMP] {
        check("advice", own.advise(0..8, advice), Ok(()));
    }
    let (_, flags) = own.smaps(["Size"]);
    let has = |flag: &str| flags.split(' ').any(|known| known == flag);
    let all = ["rd", "wr", "mr", "mw", "me", "rr", "dc", "dd", "ac"].map(has);
    check(&format!("flags {flags:?}"), all, [true; 9]);

    let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap_or_default();
    let head = rollup.lines().next().unwrap_or_default();
    check("the rollup", head.ends_with("[rollup]"), true);
    let anonymous = kib("smaps_rollup", "Pss_Anon");
    if anonymous < 16 || kib("smaps_rollup", "Rss") < anonymous {
        fail(format!("the rollup does not add up: {rollup}"));
    }
    if kib("status", "RssShmem") < 4 || kib("status", "VmRSS") < kib("status", "RssAnon") {
        fail("status does not add up");
    }
}
