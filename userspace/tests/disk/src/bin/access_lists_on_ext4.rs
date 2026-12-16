//! Access control lists on an ext4, which has them whatever it is mounted
//! with.

use cases::access_lists::{check, get, list, set, ACCESS};
use cases::identity::{expect, must};
use cases::namespaces::MS_REMOUNT;
use cases::raw::{at, call, text, Sys, EINVAL};

fn remount(options: &str) -> Result<u64, i32> {
    let (none, root, options) = (text("none"), text("/"), text(options));
    let args = [at(&none), at(&root), 0, MS_REMOUNT, at(&options)];
    call(Sys::mount, args)
}

fn main() {
    check("");

    expect(remount("noacl"), Err(EINVAL), "to turn them off");
    expect(remount("acl"), Ok(0), "to turn them on");
    let mounts = must(std::fs::read_to_string("/proc/mounts"), "/proc/mounts");
    let root = mounts.lines().find(|line| line.contains(" / ext4 "));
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
