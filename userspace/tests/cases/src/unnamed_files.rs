//! Files of `O_TMPFILE`, which have no name until `linkat` gives them one,
//! on whatever filesystem a directory is of.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

use crate::identity::{become_user, expect, isolated, must, GROUP, USER};
use crate::raw::{at, call, text, Sys, CWD, EINVAL, ENOENT, ENOTDIR, EOPNOTSUPP};

const O_WRONLY: i32 = 1;
const O_RDWR: i32 = 2;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_DIRECTORY: i32 = if cfg!(target_arch = "aarch64") {
    0o40000
} else {
    0o200000
};
const O_TMPFILE: i32 = 0o20000000 | O_DIRECTORY;
const AT_SYMLINK_FOLLOW: u64 = 0x400;
const AT_EMPTY_PATH: u64 = 0x1000;

/// Opens a file without a name in `dir`.
fn open(dir: &str, flags: i32, mode: u64) -> Result<File, i32> {
    let dir = text(dir);
    let fd = call(Sys::openat, [CWD, at(&dir), flags as u64, mode])?;
    // SAFETY: the descriptor is new, so nobody else's.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

fn link_by_descriptor(file: &File, to: &str) -> Result<u64, i32> {
    let (from, to) = (text(""), text(to));
    let fd = file.as_raw_fd() as u64;
    call(Sys::linkat, [fd, at(&from), CWD, at(&to), AT_EMPTY_PATH])
}

fn link_by_proc(file: &File, to: &str) -> Result<u64, i32> {
    let from = text(&format!("/proc/self/fd/{}", file.as_raw_fd()));
    let flags = AT_SYMLINK_FOLLOW;
    call(Sys::linkat, [CWD, at(&from), CWD, at(&text(to)), flags])
}

fn links(file: &File) -> u64 {
    must(file.metadata().map_err(|_| 0), "fstat").nlink()
}

fn entries(dir: &str) -> usize {
    must(fs::read_dir(dir).map_err(|_| 0), "listing").count()
}

/// Checks files without a name in `base`, a directory that is there.
pub fn check(base: &str) {
    let dir = format!("{base}/unnamed_files");
    must(fs::create_dir(&dir).map_err(|_| 0), "mkdir");
    let path = |name: &str| format!("{dir}/{name}");

    let mut file = must(open(&dir, O_TMPFILE | O_RDWR, 0o640), "O_TMPFILE");
    let data = vec![b'u'; 300_000];
    must(file.write_all(&data).map_err(|_| 0), "writing it");
    let meta = must(file.metadata().map_err(|_| 0), "fstat");
    expect((meta.nlink(), meta.mode()), (0, 0o100640), "what it is");
    expect(meta.len(), data.len() as u64, "its size");
    expect(entries(&dir), 0, "the names in the directory");
    let shown = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()));
    let want = format!("{dir}/#{} (deleted)", meta.ino());
    let shown = shown.map(|shown| shown.display().to_string());
    expect(shown.ok(), Some(want), "what /proc/self/fd shows");

    // A name makes it a file like others, with any number of names.
    must(link_by_proc(&file, &path("named")), "naming it");
    expect(links(&file), 1, "its links");
    must(link_by_descriptor(&file, &path("again")), "naming it again");
    expect(links(&file), 2, "its links");
    expect(fs::read(path("named")).ok(), Some(data), "its contents");
    must(fs::remove_file(path("named")).map_err(|_| 0), "unlink");
    must(fs::remove_file(path("again")).map_err(|_| 0), "unlink");
    expect(links(&file), 0, "its links");
    let late = link_by_proc(&file, &path("late"));
    expect(late, Err(ENOENT), "naming it once all names are gone");
    must(file.rewind().map_err(|_| 0), "rewinding");
    let mut read = Vec::new();
    must(file.read_to_end(&mut read).map_err(|_| 0), "reading it");
    expect(read.len(), 300_000, "what an open one still holds");

    // With O_EXCL it never gets a name.
    let private = must(open(&dir, O_TMPFILE | O_EXCL | O_WRONLY, 0o600), "O_EXCL");
    let refused = link_by_proc(&private, &path("private"));
    expect(refused, Err(ENOENT), "naming one of O_EXCL");
    let refused = link_by_descriptor(&private, &path("private"));
    expect(refused, Err(ENOENT), "naming one of O_EXCL by descriptor");

    // It must be opened to write, in a directory, and not created.
    for (flags, want) in [
        (O_TMPFILE, EINVAL),
        (O_TMPFILE | O_CREAT | O_RDWR, EINVAL),
        (O_TMPFILE & !O_DIRECTORY | O_RDWR, EINVAL),
    ] {
        let refused = open(&dir, flags, 0o600).err();
        expect(refused, Some(want), &format!("flags {flags:#o}"));
    }
    must(File::create(path("plain")).map_err(|_| 0), "creating");
    let refused = open(&path("plain"), O_TMPFILE | O_RDWR, 0o600).err();
    expect(refused, Some(ENOTDIR), "in a file");
    let refused = open("/proc", O_TMPFILE | O_RDWR, 0o600).err();
    expect(refused, Some(EOPNOTSUPP), "in /proc");

    // The group of a set-group-ID directory is its own.
    let shared = path("shared");
    must(fs::create_dir(&shared).map_err(|_| 0), "mkdir");
    let grouped = std::os::unix::fs::chown(&shared, None, Some(GROUP));
    must(grouped.map_err(|_| 0), "chgrp");
    let mode = fs::Permissions::from_mode(0o2777);
    must(fs::set_permissions(&shared, mode).map_err(|_| 0), "chmod");
    let file = must(open(&shared, O_TMPFILE | O_RDWR, 0o666), "O_TMPFILE");
    let meta = must(file.metadata().map_err(|_| 0), "fstat");
    expect(meta.gid(), GROUP, "the group");
    expect(meta.mode(), 0o100644, "the mode, less the umask");

    // Who opened it needs no capability to name it, who was handed it does.
    isolated(|| {
        become_user(USER, GROUP, &[GROUP]);
        let refused = link_by_descriptor(&file, &format!("{shared}/handed"));
        expect(refused, Err(ENOENT), "naming one another user opened");
        let own = must(open(&shared, O_TMPFILE | O_RDWR, 0o600), "O_TMPFILE");
        must(link_by_descriptor(&own, &format!("{shared}/own")), "naming");
        let named = OpenOptions::new()
            .read(true)
            .mode(0o0)
            .open(format!("{shared}/own"));
        let named = must(
            named.and_then(|named| named.metadata()).map_err(|_| 0),
            "stat",
        );
        expect((named.uid(), named.nlink()), (USER, 1), "the owner");
    });
    must(fs::remove_dir_all(&dir).map_err(|_| 0), "cleaning up");
}
