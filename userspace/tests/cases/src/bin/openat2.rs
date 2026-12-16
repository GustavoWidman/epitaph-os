//! `openat2`: where each `RESOLVE_*` flag lets a path go, how the size of
//! `struct open_how` may differ from the one the kernel knows, and which
//! arguments `openat` takes that this call refuses.

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{
    at, call, text, Sys, CWD, E2BIG, EAGAIN, EBADF, EINVAL, ELOOP, ENOENT, ENOTDIR, EXDEV,
};

const NO_XDEV: u64 = 0x1;
const NO_MAGICLINKS: u64 = 0x2;
const NO_SYMLINKS: u64 = 0x4;
const BENEATH: u64 = 0x8;
const IN_ROOT: u64 = 0x10;
const CACHED: u64 = 0x20;

const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_PATH: u64 = 0o10000000;
const TMPFILE: u64 = 0o20000000;
const O_DIRECTORY: u64 = if cfg!(target_arch = "x86_64") {
    0o200000
} else {
    0o40000
};
const O_NOFOLLOW: u64 = if cfg!(target_arch = "x86_64") {
    0o400000
} else {
    0o100000
};

const TREE: &str = "/tmp/openat2";

fn open(dir: u64, path: &str, how: [u64; 3]) -> Result<File, i32> {
    sized(dir, path, &how, 24)
}

fn sized(dir: u64, path: &str, how: &[u64], size: u64) -> Result<File, i32> {
    let path = text(path);
    let fd = call(Sys::openat2, [dir, at(&path), how.as_ptr() as u64, size])?;
    // SAFETY: a new descriptor.
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

/// The contents of the file `path` leads to under `resolve`.
fn read(dir: u64, path: &str, resolve: u64) -> Result<String, i32> {
    let mut found = String::new();
    let mut file = open(dir, path, [0, 0, resolve])?;
    must(file.read_to_string(&mut found), "read");
    Ok(found)
}

fn resolving(dir: &File) {
    let fd = dir.as_raw_fd() as u64;
    let inside = || Ok("inside".to_string());
    let outside = || Ok("outside".to_string());
    let ends = [
        // Path, and where it leads with no rule, BENEATH, IN_ROOT,
        // NO_SYMLINKS and NO_MAGICLINKS.
        (
            "sub/file",
            [inside(), inside(), inside(), inside(), inside()],
        ),
        (
            "sub/../sub/file",
            [inside(), inside(), inside(), inside(), inside()],
        ),
        ("near", [inside(), inside(), inside(), Err(ELOOP), inside()]),
        (
            "../file",
            [outside(), Err(EXDEV), Err(ENOENT), outside(), outside()],
        ),
        (
            "sub/../../dir/sub/file",
            [inside(), Err(EXDEV), Err(ENOENT), inside(), inside()],
        ),
        (
            "up",
            [outside(), Err(EXDEV), Err(ENOENT), Err(ELOOP), outside()],
        ),
        (
            "far",
            [outside(), Err(EXDEV), Err(ENOENT), Err(ELOOP), outside()],
        ),
        (
            "rooted",
            [Err(ENOENT), Err(EXDEV), inside(), Err(ELOOP), Err(ENOENT)],
        ),
        (
            "/sub/file",
            [Err(ENOENT), Err(EXDEV), inside(), Err(ENOENT), Err(ENOENT)],
        ),
        (
            "missing",
            [
                Err(ENOENT),
                Err(ENOENT),
                Err(ENOENT),
                Err(ENOENT),
                Err(ENOENT),
            ],
        ),
    ];
    for (path, wanted) in ends {
        let rules = [0, BENEATH, IN_ROOT, NO_SYMLINKS, NO_MAGICLINKS];
        for (rule, want) in rules.into_iter().zip(wanted) {
            let got = read(fd, path, rule);
            expect(got, want, &format!("{path} with resolve {rule:#x}"));
        }
    }
    expect(read(fd, "sub/file", CACHED), inside(), "RESOLVE_CACHED");

    let link = format!("/proc/self/fd/{fd}/sub/file");
    expect(read(CWD, &link, 0), inside(), "a magic link");
    expect(
        read(CWD, &link, NO_MAGICLINKS),
        Err(ELOOP),
        "a magic link forbidden",
    );
    expect(read(CWD, &link, NO_SYMLINKS), Err(ELOOP), "as any link");
    let root = must(File::open("/"), "open /");
    let under = &link[1..];
    let scoped = read(root.as_raw_fd() as u64, under, BENEATH);
    expect(scoped, Err(EXDEV), "a magic link with BENEATH");

    let mounted = open(root.as_raw_fd() as u64, "proc/version", [0, 0, NO_XDEV]);
    expect(mounted.err(), Some(EXDEV), "into a mount");
    let version = open(CWD, "/proc/version", [0, 0, NO_XDEV]);
    expect(version.err(), Some(EXDEV), "into a mount from the root");
    let proc = must(File::open("/proc"), "open /proc");
    let proc = proc.as_raw_fd() as u64;
    expect(
        open(proc, "version", [0, 0, NO_XDEV]).err(),
        None,
        "within a mount",
    );
    let out = open(proc, "../tmp", [0, 0, NO_XDEV]);
    expect(out.err(), Some(EXDEV), "out of a mount");

    let nofollow = [O_PATH | O_NOFOLLOW, 0, NO_SYMLINKS];
    expect(
        open(fd, "near", nofollow).err(),
        None,
        "the last link itself",
    );
    let made = open(fd, "made", [O_CREAT | 1, 0o600, BENEATH]);
    expect(made.err(), None, "creating beneath");
    expect(
        fs::metadata(format!("{TREE}/dir/made")).is_ok(),
        true,
        "the new file",
    );
    let made = open(fd, "up", [O_CREAT | 1, 0o600, BENEATH]);
    expect(made.err(), Some(EXDEV), "creating outside");
    let unnamed = [O_DIRECTORY | TMPFILE | 2, 0o600, BENEATH];
    expect(open(fd, "sub", unnamed).err(), None, "O_TMPFILE beneath");
    let made = open(fd, "..", unnamed);
    expect(made.err(), Some(EXDEV), "O_TMPFILE outside");
    let file = must(File::open(format!("{TREE}/file")), "open");
    let under_file = read(file.as_raw_fd() as u64, "/x", IN_ROOT);
    expect(under_file, Err(ENOTDIR), "a file as the root");
}

fn descriptors(dir: &File) {
    const EMPTY: u64 = 1 << 26;
    const REGULAR: u64 = 1 << 32;
    const EFTYPE: i32 = 134;
    let d = dir.as_raw_fd() as u64;
    let (read, write) = cases::sys::pipe_pair();
    let pipe = open(read as u64, "", [EMPTY, 0, 0]).unwrap();
    assert_eq!(
        open(read as u64, "", [EMPTY | REGULAR, 0, 0]).err(),
        Some(EFTYPE)
    );
    cases::supervise::close(read);
    cases::supervise::close(write);
    drop(pipe);
    let socket = std::os::unix::net::UnixDatagram::unbound().unwrap();
    let fd = socket.as_raw_fd() as u64;
    assert_eq!(open(fd, "", [EMPTY, 0, 0]).err(), Some(cases::raw::ENXIO));
    assert!(open(fd, "", [EMPTY | O_PATH, 0, 0]).is_ok());
    cases::identity::isolated(|| {
        const FAIL: u64 = (-10004i64) as u64;
        cases::identity::become_user(1000, 1000, &[]);
        assert_eq!(call(Sys::fchroot, [FAIL, 0]), Err(cases::raw::EPERM));
        call(Sys::prctl, [38, 1, 0, 0, 0]).unwrap();
        call(Sys::fchroot, [FAIL, 0]).unwrap();
        call(Sys::fchdir, [FAIL]).unwrap();
        for name in ["/", "/tmp", ".", "..", "file"] {
            assert_eq!(
                open(CWD, name, [O_PATH, 0, 0]).err(),
                Some(cases::raw::EOPNOTSUPP)
            );
        }
        assert!(open(d, "sub/file", [0; 3]).is_ok());
    });
    let file = must(open(d, "sub/file", [O_PATH, 0, 0]), "path descriptor");
    let fd = file.as_raw_fd() as u64;
    let mut reopened = must(open(fd, "", [EMPTY | REGULAR, 0, 0]), "reopen file");
    let mut data = String::new();
    must(reopened.read_to_string(&mut data), "read reopened");
    assert_eq!(data, "inside");
    let plain = must(
        call(Sys::openat, [fd, at(&text("")), EMPTY, 0]),
        "openat empty",
    );
    // SAFETY: openat returned a fresh descriptor.
    let mut plain = unsafe { File::from_raw_fd(plain as i32) };
    data.clear();
    must(plain.read_to_string(&mut data), "independent offset");
    assert_eq!(data, "inside");
    assert_eq!(open(fd, "", [0; 3]).err(), Some(ENOENT));
    assert_eq!(open(u64::MAX, "", [EMPTY, 0, 0]).err(), Some(EBADF));
    assert_eq!(
        open(fd, "", [EMPTY | O_DIRECTORY, 0, 0]).err(),
        Some(ENOTDIR)
    );
    assert!(open(fd, "", [EMPTY | O_PATH, 0, 0]).is_ok());
    assert!(open(d, "near", [REGULAR, 0, 0]).is_ok());
    for name in ["sub", "/dev/null"] {
        assert_eq!(open(d, name, [REGULAR, 0, 0]).err(), Some(EFTYPE));
    }
    for extra in [O_PATH, O_DIRECTORY] {
        assert_eq!(
            open(d, "sub/file", [REGULAR | extra, 0, 0]).err(),
            Some(EINVAL)
        );
    }
    assert_eq!(call(Sys::fchroot, [fd, 0]), Err(ENOTDIR));
    assert_eq!(call(Sys::fchroot, [u64::MAX, 1]), Err(EINVAL));
    assert_eq!(call(Sys::fchroot, [u64::MAX, 0]), Err(EBADF));
    cases::identity::isolated(|| {
        cases::identity::become_user(1000, 1000, &[]);
        assert_eq!(call(Sys::fchroot, [d, 0]), Err(cases::raw::EPERM));
    });
    cases::identity::isolated(|| {
        let path = open(d, "sub", [O_PATH, 0, 0]).unwrap();
        assert_eq!(call(Sys::fchroot, [path.as_raw_fd() as u64, 0]), Ok(0));
        assert_eq!(fs::read_to_string("/file").unwrap(), "inside");
    });
}

fn arguments() {
    let path = "/tmp/openat2/file";
    let long = [0u64, 0, 0, 0, 0];
    let odd = [0u64, 0, 0, 0, 1];
    let opened = |how: &[u64], size| sized(CWD, path, how, size).err();
    expect(opened(&long, 24), None, "the size it has");
    expect(opened(&long, 40), None, "a larger one with zeros");
    expect(opened(&long, 29), None, "an odd size");
    expect(opened(&odd, 32), None, "a size that leaves out the byte");
    expect(opened(&odd, 40), Some(E2BIG), "bytes it does not know");
    expect(opened(&long, 23), Some(EINVAL), "a size too small");
    expect(opened(&long, 4097), Some(E2BIG), "more than a page");

    let refused = |how: [u64; 3]| expect(opened(&how, 24), Some(EINVAL), &format!("{how:x?}"));
    refused([1 << 40, 0, 0]);
    refused([1 << 30, 0, 0]);
    refused([0, 0o600, 0]);
    refused([O_CREAT, 0o10600, 0]);
    refused([0, 0, 0x40]);
    refused([0, 0, BENEATH | IN_ROOT]);
    refused([O_PATH | O_CREAT, 0, 0]);
    refused([O_PATH | 2, 0, 0]);
    refused([O_CREAT | O_DIRECTORY, 0o600, 0]);
    refused([TMPFILE | 2, 0o600, 0]);
    for flags in [O_CREAT, O_TRUNC] {
        let got = opened(&[flags | 1, 0, CACHED], 24);
        expect(got, Some(EAGAIN), "RESOLVE_CACHED with a change");
    }

    let nowhere = |path, resolve| open(u64::MAX, path, [0, 0, resolve]).err();
    expect(nowhere(path, 0), None, "a full path needs no directory");
    expect(nowhere("file", 0), Some(EBADF), "a relative one does");
    expect(nowhere(path, IN_ROOT), Some(EBADF), "and so does a root");
}

/// A directory that is moved out of `dir` while `..` climbs through it leads
/// nobody outside.
fn racing(dir: &File) {
    let (inside, outside) = (format!("{TREE}/dir/moves"), format!("{TREE}/moves"));
    must(fs::create_dir_all(format!("{inside}/a/b")), "directories");
    let over = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            while !over.load(Ordering::Relaxed) {
                must(fs::rename(&inside, &outside), "a move out");
                must(fs::rename(&outside, &inside), "a move back");
            }
        });
        for rule in [BENEATH, IN_ROOT].repeat(2000) {
            let found = read(dir.as_raw_fd() as u64, "moves/a/b/../../../file", rule);
            let known = [ENOENT, EAGAIN, EXDEV];
            if !found.as_ref().is_err_and(|err| known.contains(err)) {
                over.store(true, Ordering::Relaxed);
                fail(format!("a walk during moves: {found:?}"));
            }
        }
        over.store(true, Ordering::Relaxed);
    });
}

fn main() {
    let _ = fs::remove_dir_all(TREE);
    let made = (|| {
        fs::create_dir_all(format!("{TREE}/dir/sub"))?;
        fs::write(format!("{TREE}/dir/sub/file"), "inside")?;
        fs::write(format!("{TREE}/file"), "outside")?;
        symlink("sub/file", format!("{TREE}/dir/near"))?;
        symlink("../file", format!("{TREE}/dir/up"))?;
        symlink(format!("{TREE}/file"), format!("{TREE}/dir/far"))?;
        symlink("/sub/file", format!("{TREE}/dir/rooted"))?;
        File::open(format!("{TREE}/dir"))
    })();
    let dir = made.unwrap_or_else(|err| fail(err));
    descriptors(&dir);
    resolving(&dir);
    arguments();
    racing(&dir);
    let _ = fs::remove_dir_all(TREE);
}
