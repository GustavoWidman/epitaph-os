//! `cachestat` on the ext4 root: the pages of a range in memory and those not
//! yet on the disk, once written, synced and dropped with
//! `POSIX_FADV_DONTNEED`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;

use cases::identity::{become_user, expect, isolated, must};
use cases::raw::{call, Sys, EBADF, EFAULT, EINVAL, EPERM};

const PATH: &str = "/cachestat";
const PAGE: u64 = 4096;
const PAGES: u64 = 32;
const POSIX_FADV_DONTNEED: u64 = 4;

/// The pages in memory, dirty and being written of a range, which the call
/// returns first of five counts.
fn cachestat(file: &File, start: u64, len: u64) -> Result<[u64; 3], i32> {
    let range = [start, len];
    let mut stat = [0u64; 5];
    let fd = file.as_raw_fd() as u64;
    let args = [fd, range.as_ptr() as u64, stat.as_mut_ptr() as u64, 0];
    call(Sys::cachestat, args)?;
    Ok([stat[0], stat[1], stat[2]])
}

fn advise(file: &File, start: u64, len: u64, advice: u64) {
    let args = [file.as_raw_fd() as u64, start, len, advice];
    must(call(Sys::fadvise64, args), "fadvise64");
}

fn main() {
    let _ = fs::remove_file(PATH);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    let mut file = must(options.open(PATH), "create");
    expect(cachestat(&file, 0, 0), Ok([0; 3]), "an empty file");
    must(file.write_all(&vec![1; (PAGES * PAGE) as usize]), "write");
    expect(
        cachestat(&file, 0, 0),
        Ok([PAGES, PAGES, 0]),
        "a file just written",
    );
    expect(cachestat(&file, PAGE, PAGE), Ok([1, 1, 0]), "one page");
    expect(
        cachestat(&file, PAGE - 1, 2),
        Ok([2, 2, 0]),
        "two bytes of two pages",
    );
    expect(
        cachestat(&file, PAGES * PAGE, 0),
        Ok([0; 3]),
        "past the end",
    );
    must(file.sync_all(), "fsync");
    expect(
        cachestat(&file, 0, 0),
        Ok([PAGES, 0, 0]),
        "a file on the disk",
    );

    advise(&file, 2 * PAGE + 1, 4 * PAGE, POSIX_FADV_DONTNEED);
    // Linux may hold several pages as one, which stays if any of it does.
    let left = must(cachestat(&file, 0, 8 * PAGE), "cachestat")[0];
    expect(
        (5..=8).contains(&left),
        true,
        "pages not wholly inside stay",
    );
    advise(&file, 0, 0, POSIX_FADV_DONTNEED);
    expect(cachestat(&file, 0, 0), Ok([0; 3]), "after all went");
    let mut again = must(File::open(PATH), "open");
    must(again.read_exact(&mut [0u8; PAGE as usize]), "read");
    expect(
        cachestat(&file, 0, PAGE),
        Ok([1, 0, 0]),
        "a page read again",
    );

    let call = |args: [u64; 4]| call(Sys::cachestat, args);
    let range = [0u64; 2];
    let mut stat = [0u64; 5];
    let (at, to) = (range.as_ptr() as u64, stat.as_mut_ptr() as u64);
    let fd = file.as_raw_fd() as u64;
    expect(call([fd, at, to, 1]), Err(EINVAL), "a flag");
    expect(call([fd, 8, to, 0]), Err(EFAULT), "a range nobody can read");
    expect(
        call([fd, at, 8, 0]),
        Err(EFAULT),
        "a result nobody can write",
    );
    expect(call([99, at, to, 0]), Err(EBADF), "no file");
    must(
        fs::set_permissions(PATH, fs::Permissions::from_mode(0o644)),
        "chmod",
    );
    isolated(|| {
        become_user(1000, 1000, &[]);
        let file = must(File::open(PATH), "open as a user");
        expect(
            cachestat(&file, 0, 0),
            Err(EPERM),
            "a file of somebody else",
        );
    });
    must(fs::remove_file(PATH), "remove");
}
