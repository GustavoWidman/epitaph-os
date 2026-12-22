//! Data that the disk did not take fails `syncfs` once for each open file of
//! the filesystem, whichever file lost it and whoever heard of it from
//! `fsync`, and for one opened later only if no `syncfs` told of it. Block 9 of
//! /bad-write on the spare disk does not write.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::process::Command;

use cases::fail;
use cases::identity::{expect, must};
use cases::namespaces::open_path;
use cases::raw::{call, Sys};

const ROOT: &str = "/lost-syncfs";
const BAD: u64 = 9 * 4096;
const EBADF: i32 = 9;
const EIO: i32 = 5;

fn run(tool: &str, args: &[&str]) -> String {
    let output = must(
        Command::new(format!("/nix/profile/disk/{tool}"))
            .args(args)
            .output(),
        tool,
    );
    if !output.status.success() {
        let errors = String::from_utf8_lossy(&output.stderr);
        fail(format!("{tool} {args:?} failed: {errors}"));
    }
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn syncfs(file: &File) -> Result<u64, i32> {
    call(Sys::syncfs, [file.as_raw_fd() as u64])
}

fn main() {
    // Where findfs looks for the disks.
    if !Path::new("/sys/block").exists() {
        run("mount", &["-t", "sysfs", "none", "/sys"]);
    }
    must(fs::create_dir(ROOT), "mkdir");
    let disk = run("findfs", &["LABEL=spare"]);
    run("mount", &["-t", "ext4", &disk, ROOT]);
    let path = format!("{ROOT}/bad-write");
    let writer = must(OpenOptions::new().write(true).open(&path), "open");
    let other = must(File::open(format!("{ROOT}/bad-read")), "open another");
    expect(syncfs(&other), Ok(0), "syncfs before");
    must(writer.write_all_at(b"lost", BAD), "write");
    let synced = writer.sync_data().map_err(|err| err.raw_os_error());
    expect(synced, Err(Some(EIO)), "fdatasync");
    let late = must(File::open(ROOT), "open the root");
    for (file, name) in [(&other, "another file"), (&late, "one opened later")] {
        expect(syncfs(file), Err(EIO), &format!("syncfs of {name}"));
        expect(syncfs(file), Ok(0), &format!("the next of {name}"));
    }
    let latest = must(File::open(ROOT), "open the root again");
    expect(
        syncfs(&latest),
        Ok(0),
        "syncfs of one opened after it was told",
    );
    expect(syncfs(&writer), Err(EIO), "syncfs of the writer");
    let place = open_path(ROOT);
    let synced = call(Sys::syncfs, [place]);
    expect(synced, Err(EBADF), "syncfs of a place");
    must(call(Sys::close, [place]), "close");
    drop((writer, other, late, latest));
    run("umount", &[ROOT]);
    must(fs::remove_dir(ROOT), "rmdir");
}
