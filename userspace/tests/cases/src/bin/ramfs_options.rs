//! Root permissions on ramfs, the lifetime of noswap on tmpfs and an option that
//! is set again and again.

use std::fs;
use std::os::unix::fs::MetadataExt;

use cases::identity::{expect, must};
use cases::mount_fds::{attach, close, command, fsmount, fsopen, set, CREATE};
use cases::namespaces::{umount, MS_REMOUNT};
use cases::raw::{at, call, text, Sys, EINVAL};
use cases::turns::is_epitaph;

const HERE: &str = "/tmp/ramfs_options";

fn mount(kind: &str, flags: u64, options: &str) -> Result<u64, i32> {
    let (kind, target, options) = (text(kind), text(HERE), text(options));
    let args = [at(&kind), at(&target), at(&kind), flags, at(&options)];
    call(Sys::mount, args)
}

fn line(path: &str, target: usize) -> String {
    let table = must(fs::read_to_string(path), path);
    let line = table
        .lines()
        .find(|line| line.split(' ').nth(target) == Some(HERE))
        .unwrap();
    // Linux can also report its configured inode width on tmpfs.
    line.replace(",inode64", "").replace(",inode32", "")
}

fn shown(options: &str) {
    let mounts = line("/proc/mounts", 1);
    let info = line("/proc/self/mountinfo", 4);
    assert_eq!(
        mounts.split(' ').nth(3).unwrap(),
        format!("rw,relatime{options}")
    );
    assert_eq!(info.split(' ').next_back().unwrap(), format!("rw{options}"));
}

fn root() {
    let root = must(fs::metadata(HERE), "ramfs root");
    expect(root.mode() & 0o7777, 0o751, "root mode");
    expect((root.uid(), root.gid()), (0, 0), "root owner");
    shown(",mode=751");
    must(umount(HERE, 0), "umount ramfs");
}

fn ramfs() {
    let with = |options| mount("ramfs", 0, options);
    expect(with("mode=0781"), Err(EINVAL), "bad mode");
    must(with("mode=0755,uid=bad"), "default mode");
    shown("");
    must(umount(HERE, 0), "umount ramfs");
    must(with("uid=1,gid=2,size=bad,unknown,mode=0751"), "ramfs");
    root();

    let fd = must(fsopen("ramfs"), "fsopen");
    expect(set(fd, "mode", Some("0781")), Err(EINVAL), "bad mode");
    must(set(fd, "mode", Some("0751")), "mode");
    must(set(fd, "uid", Some("1")), "uid");
    must(set(fd, "gid", Some("2")), "gid");
    must(set(fd, "size", Some("bad,mode=0")), "size");
    must(set(fd, "unknown", None), "unknown flag");
    must(command(fd, CREATE), "create");
    let mount = must(fsmount(fd, 0), "fsmount");
    must(attach(mount, HERE), "attach");
    close(mount);
    close(fd);
    root();
}

fn tmpfs() {
    let remount = |options| mount("tmpfs", MS_REMOUNT, options);
    must(mount("tmpfs", 0, "noswap,mode=0750,gid=2"), "tmpfs");
    shown(",mode=750,gid=2,noswap");
    must(remount("size=1m"), "omit noswap");
    shown(",size=1024k,mode=750,gid=2,noswap");
    must(remount("noswap"), "repeat noswap");
    expect(remount("swap"), Err(EINVAL), "enable swap");
    shown(",size=1024k,mode=750,gid=2,noswap");
    must(umount(HERE, 0), "umount tmpfs");

    must(mount("tmpfs", 0, ""), "plain tmpfs");
    expect(remount("noswap"), Err(EINVAL), "disable swap");
    shown("");
    must(umount(HERE, 0), "umount tmpfs");
}

/// The last value of an option counts. Epitaph takes a page of them in all.
fn again_and_again() {
    let fd = must(fsopen("tmpfs"), "fsopen");
    let value = format!("{:0>200}", "700");
    let refused = (0..100).find_map(|_| set(fd, "mode", Some(&value)).err());
    expect(refused, is_epitaph().then_some(EINVAL), "many options");
    if refused.is_none() {
        must(set(fd, "mode", Some("0750")), "mode");
    }
    must(command(fd, CREATE), "create");
    let mount = must(fsmount(fd, 0), "fsmount");
    must(attach(mount, HERE), "attach");
    close(mount);
    close(fd);
    let mode = if refused.is_none() { 0o750 } else { 0o700 };
    let root = must(fs::metadata(HERE), "tmpfs root");
    expect(root.mode() & 0o7777, mode, "root mode");
    must(umount(HERE, 0), "umount tmpfs");
}

fn main() {
    must(fs::create_dir(HERE), "mkdir");
    ramfs();
    tmpfs();
    again_and_again();
    must(fs::remove_dir(HERE), "rmdir");
}
