//! `io.stat`: what a program reads from a disk and writes to it counts for its
//! group and for those above that, also what is written back once it is gone,
//! and stays with those above when the group goes.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;

use cases::groups::{spawn_in, Group};
use cases::identity::{expect, must};
use cases::raw::ENODEV;
use cases::sys;
use disk::device::{self, O_DIRECT};
use disk::RANDOM_PATH;

const LENGTH: u64 = 4 << 20;
const FILE: &str = "/cgroup-io";

/// Has a child in `group` do `work`.
fn in_group(group: &Group, work: impl FnOnce()) {
    let child = spawn_in(group, || {
        work();
        0
    });
    expect(sys::exit_code(sys::wait(child)), Some(0), "the child");
}

fn main() {
    let above = Group::new("io", "+memory +io");
    above.set("cgroup.subtree_control", "+memory +io");
    let [group, beside] = ["one", "beside"].map(|name| above.below(name));
    expect(group.read("io.stat").as_str(), "", "a new group");

    in_group(&group, || {
        let mut file = must(File::create(FILE), FILE);
        must(file.write_all(&vec![7; LENGTH as usize]), "a write");
    });
    must(File::open(FILE).and_then(|file| file.sync_all()), "fsync");
    for group in [&group, &above] {
        let written = group.sent("wbytes");
        expect(written >= LENGTH, true, &format!("{written} written"));
    }

    let before = group.sent("rbytes");
    in_group(&group, || {
        let mut options = OpenOptions::new();
        let file = options.read(true).custom_flags(O_DIRECT).open(RANDOM_PATH);
        let mut buffer = device::Aligned::new(LENGTH as usize);
        must(must(file, RANDOM_PATH).read_exact(&mut buffer), "O_DIRECT");
    });
    let read = group.sent("rbytes") - before;
    expect(read >= LENGTH, true, &format!("{read} read"));
    expect(beside.read("io.stat").as_str(), "", "a group beside it");

    let (major, minor) = device::whole(device::of("/"));
    let said = group.read("io.stat");
    let line = said.starts_with(&format!("{major}:{minor} rbytes="));
    expect(line, true, &format!("the number of the disk in {said:?}"));
    group.set("io.weight", "default 250");
    expect(
        group.read("io.weight").as_str(),
        "default 250\n",
        "a weight",
    );
    expect(
        group.write("io.weight", "4095:4095 10"),
        Err(ENODEV),
        "the weight of a disk that is not there",
    );

    let sums = ["rbytes", "wbytes"].map(|field| above.sent(field));
    drop(group);
    let left = ["rbytes", "wbytes"].map(|field| above.sent(field));
    let grew = left.iter().zip(sums).all(|(left, sum)| *left >= sum);
    expect(grew, true, &format!("{sums:?}, then {left:?}"));
    must(fs::remove_file(FILE), FILE);
}
