//! Access control lists on the root, which has them whatever it is mounted
//! with. A Cairn volume does not know the options for them.

use cases::access_lists::{check, get, list, set, ACCESS};
use cases::identity::{expect, must};
use cases::namespaces::MS_REMOUNT;
use cases::raw::{at, call, text, Sys, EINVAL};
use disk::{is_on_cairn, root};

fn remount(options: &str) -> Result<u64, i32> {
    let (none, root, options) = (text("none"), text("/"), text(options));
    let args = [at(&none), at(&root), 0, MS_REMOUNT, at(&options)];
    call(Sys::mount, args)
}

fn main() {
    check("");

    expect(remount("noacl"), Err(EINVAL), "to turn them off");
    let known = match is_on_cairn() {
        true => Err(EINVAL),
        false => Ok(0),
    };
    expect(remount("acl"), known, "to turn them on");
    let mounts = must(std::fs::read_to_string("/proc/mounts"), "/proc/mounts");
    let on_root = format!(" / {} ", root().1);
    let root = mounts.lines().find(|line| line.contains(&on_root));
    let options = root.and_then(|line| line.split(' ').nth(3));
    let shown = options.is_some_and(|options| options.contains("acl"));
    expect(shown, false, "an option that says nothing new");

    // Longer than the room in an inode.
    let path = "/access-list-in-a-block";
    must(std::fs::write(path, "data"), path);
    let named: Vec<_> = (1000..1200).map(|user| (2, 4, user)).collect();
    let long = list(0o600, &named, 4);
    must(set(path, ACCESS, &long), "a long list");
    expect(get(path, ACCESS), Ok(long), "that list");
}
