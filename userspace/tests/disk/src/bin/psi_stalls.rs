//! A disk request and a memory.high throttle charge their respective PSI
//! buckets even with no CPU controller enabled in the group.
use std::fs::OpenOptions;
use std::os::unix::fs::{FileExt, OpenOptionsExt};

use cases::groups::{spawn_in, touch, Group};
use cases::sys;
use disk::{
    device::{Aligned, O_DIRECT},
    RANDOM_PATH,
};

fn measure(group: &Group, resource: &str, work: impl FnOnce()) {
    let total = || {
        let text = group.read(resource);
        let some = text.lines().next().unwrap();
        some.split_once("total=").unwrap().1.parse::<u64>().unwrap()
    };
    let before = total();
    let child = spawn_in(group, || {
        work();
        0
    });
    assert_eq!(sys::exit_code(sys::wait(child)), Some(0));
    assert!(total() > before, "no stalls in {resource}");
}

fn main() {
    let group = Group::new("psi-stalls", "+memory");
    // Not every filesystem goes past the page cache to read.
    std::fs::write("/proc/sys/vm/drop_caches", "3").unwrap();
    measure(&group, "io.pressure", || {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECT)
            .open(RANDOM_PATH)
            .unwrap();
        let mut buf = Aligned::new(4096);
        for i in 0..2048 {
            file.read_exact_at(&mut buf, 4096 * i).unwrap();
        }
    });
    group.set("memory.high", 8 << 20);
    measure(&group, "memory.pressure", || touch((8 << 20) + (3 << 17)));
    assert!(group.number("memory.events", "high ") > 0);
}
