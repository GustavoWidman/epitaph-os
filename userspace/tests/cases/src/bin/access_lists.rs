// standalone: Executes a copy of itself.
//! Access control lists on a tmpfs, the files that take none, and the options
//! that are no word about them.

use std::os::fd::AsRawFd;

use cases::access_lists::{check, get, list, set, ACCESS};
use cases::identity::{expect, must};
use cases::namespaces::{inside, mount, umount, MS_REMOUNT};
use cases::raw::{at, call, text, Sys, EINVAL, EOPNOTSUPP};

fn main() {
    cases::identity::report_if_asked();
    let dir = "/tmp/access_lists";
    must(std::fs::create_dir_all(dir), dir);
    must(mount("none", dir, "tmpfs", 0), "a tmpfs");
    check(dir);
    must(umount(dir, 0), "umount");
    inside(0, files_without);
    inside(0, options);
}

fn files_without() {
    let dir = "/tmp/ramfs";
    must(std::fs::create_dir_all(dir), dir);
    must(mount("none", dir, "ramfs", 0), "ramfs");
    let acl = list(0o600, &[(2, 4, 5)], 4);
    for path in [dir, "/proc/self/comm", "/proc/self"] {
        expect(get(path, ACCESS), Err(EOPNOTSUPP), path);
        expect(set(path, ACCESS, &acl), Err(EOPNOTSUPP), path);
        expect(set(path, ACCESS, b""), Err(EOPNOTSUPP), path);
    }
    let (pipe, _other) = must(std::io::pipe(), "a pipe");
    let (fd, name) = (pipe.as_raw_fd() as u64, text(ACCESS));
    let read = call(Sys::fgetxattr, [fd, at(&name), 0, 0]);
    expect(read, Err(EOPNOTSUPP), "a pipe");
}

fn options() {
    let dir = "/tmp/options";
    must(std::fs::create_dir_all(dir), dir);
    let with = |flags: u64, options: &str| {
        let (kind, dir, options) = (text("tmpfs"), text(dir), text(options));
        let args = [at(&kind), at(&dir), at(&kind), flags, at(&options)];
        call(Sys::mount, args)
    };
    for option in ["acl", "noacl"] {
        expect(with(0, option), Err(EINVAL), option);
    }
    must(with(0, ""), "a tmpfs");
    expect(with(MS_REMOUNT, "noacl"), Err(EINVAL), "to turn them off");
}
