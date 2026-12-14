//! Inodes whose metadata is the point, on the ext4 root: modes set with
//! `chmod`, owners with `chown`, times with `utimensat` (before 1970, with
//! nanoseconds, and past 2038), fast and slow symlinks, a FIFO and a
//! character device from `mknod`, and an owned directory. Each stats as
//! set from the inode cache and again after the cache is dropped, and
//! stays under `/meta`, listed in `/meta/META` as
//! `path mode uid gid mtime nanoseconds extra` lines, `mode` in octal and
//! `extra` a symlink's target, a device's `major:minor` or `-`, for xtask to
//! check on the host.

use std::ffi::{c_char, c_int, c_uint, CString};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{chown, lchown, symlink, FileTypeExt, MetadataExt, PermissionsExt};

use cases::fail;
use disk::written::must;

const ROOT: &str = "/meta";
const AT_FDCWD: c_int = -100;
const AT_SYMLINK_NOFOLLOW: c_int = 0x100;
const S_IFIFO: c_uint = 0o010000;
const S_IFCHR: c_uint = 0o020000;

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

extern "C" {
    fn utimensat(dirfd: c_int, path: *const c_char, times: *const Timespec, flags: c_int) -> c_int;
    fn mknod(path: *const c_char, mode: c_uint, dev: u64) -> c_int;
    fn umask(mask: c_uint) -> c_uint;
    fn sync();
}

fn c(text: &str) -> CString {
    CString::new(text).expect("no NUL")
}

fn check(ret: c_int, what: &str) {
    if ret != 0 {
        fail(format!("{what} failed: {}", io::Error::last_os_error()));
    }
}

/// What an inode must show.
struct Want {
    path: String,
    mode: u32,
    uid: u32,
    gid: u32,
    /// The modification time, when the test set it.
    mtime: Option<(i64, i64)>,
    extra: String,
}

fn set_mtime(path: &str, sec: i64, nsec: i64, follow: bool) {
    let times = [Timespec { sec: 1, nsec: 0 }, Timespec { sec, nsec }];
    let flags = if follow { 0 } else { AT_SYMLINK_NOFOLLOW };
    let path_c = c(path);
    // SAFETY: the path is NUL-terminated and `times` holds two entries.
    check(
        unsafe { utimensat(AT_FDCWD, path_c.as_ptr(), times.as_ptr(), flags) },
        &format!("utimensat of {path}"),
    );
}

fn make(wants: &mut Vec<Want>) {
    let file = |name: &str| {
        let path = format!("{ROOT}/{name}");
        must(fs::write(&path, name), &format!("creating {path}"));
        path
    };

    let path = file("setuid");
    must(
        fs::set_permissions(&path, fs::Permissions::from_mode(0o4751)),
        "chmod 4751",
    );
    wants.push(Want {
        path,
        mode: 0o104751,
        uid: 0,
        gid: 0,
        mtime: None,
        extra: "-".into(),
    });

    let path = file("owned");
    must(chown(&path, Some(1234), Some(5678)), "chown 1234:5678");
    must(
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)),
        "chmod 640",
    );
    wants.push(Want {
        path,
        mode: 0o100640,
        uid: 1234,
        gid: 5678,
        mtime: None,
        extra: "-".into(),
    });

    for (name, sec, nsec) in [
        ("nanos", 1_600_000_000, 123_456_789),
        ("early", -1_000_000, 0),
        ("late", 4_000_000_000, 500_000_000),
    ] {
        let path = file(name);
        set_mtime(&path, sec, nsec, true);
        wants.push(Want {
            path,
            mode: 0o100666,
            uid: 0,
            gid: 0,
            mtime: Some((sec, nsec)),
            extra: "-".into(),
        });
    }

    let long = format!("/{}", "long-target/".repeat(20));
    for (name, target) in [("fast-link", "setuid".to_string()), ("slow-link", long)] {
        let path = format!("{ROOT}/{name}");
        must(symlink(&target, &path), &format!("symlink {path}"));
        must(lchown(&path, Some(7), Some(8)), "lchown");
        set_mtime(&path, 1_700_000_000, 42, false);
        wants.push(Want {
            path,
            mode: 0o120777,
            uid: 7,
            gid: 8,
            mtime: Some((1_700_000_000, 42)),
            extra: target,
        });
    }

    for (name, kind, dev, extra) in [
        ("fifo", S_IFIFO | 0o600, 0, "-"),
        ("null", S_IFCHR | 0o666, (1 << 8) | 3, "1:3"),
    ] {
        let path = format!("{ROOT}/{name}");
        let path_c = c(&path);
        // SAFETY: the path is NUL-terminated.
        check(
            unsafe { mknod(path_c.as_ptr(), kind, dev) },
            &format!("mknod {path}"),
        );
        wants.push(Want {
            path,
            mode: kind,
            uid: 0,
            gid: 0,
            mtime: None,
            extra: extra.into(),
        });
    }

    let path = format!("{ROOT}/dir");
    must(fs::create_dir(&path), "mkdir");
    must(chown(&path, Some(42), Some(43)), "chown of a directory");
    must(
        fs::set_permissions(&path, fs::Permissions::from_mode(0o1700)),
        "chmod 1700",
    );
    wants.push(Want {
        path,
        mode: 0o41700,
        uid: 42,
        gid: 43,
        mtime: None,
        extra: "-".into(),
    });
}

fn verify(wants: &[Want], when: &str) {
    for want in wants {
        let meta = must(
            fs::symlink_metadata(&want.path),
            &format!("stat of {} {when}", want.path),
        );
        let got = (meta.mode(), meta.uid(), meta.gid());
        if got != (want.mode, want.uid, want.gid) {
            fail(format!(
                "{} {when}: mode {:o} owner {}:{}, {:o} {}:{} expected",
                want.path, got.0, got.1, got.2, want.mode, want.uid, want.gid
            ));
        }
        if let Some(mtime) = want.mtime {
            if (meta.mtime(), meta.mtime_nsec()) != mtime {
                fail(format!(
                    "{} {when}: mtime {}.{:09}, {}.{:09} expected",
                    want.path,
                    meta.mtime(),
                    meta.mtime_nsec(),
                    mtime.0,
                    mtime.1
                ));
            }
        }
        let kind = meta.file_type();
        let extra = if kind.is_symlink() {
            must(fs::read_link(&want.path), "readlink")
                .to_string_lossy()
                .into_owned()
        } else if kind.is_char_device() {
            let rdev = meta.rdev();
            format!("{}:{}", (rdev >> 8) & 0xfff, rdev & 0xff)
        } else {
            "-".into()
        };
        if extra != want.extra {
            fail(format!(
                "{} {when}: {extra}, {} expected",
                want.path, want.extra
            ));
        }
    }
}

fn main() {
    // SAFETY: a plain call.
    unsafe { umask(0) };
    must(fs::create_dir_all(ROOT), "creating /meta");
    let mut wants = Vec::new();
    make(&mut wants);
    verify(&wants, "from the inode cache");
    // SAFETY: a plain call.
    unsafe { sync() };
    must(
        fs::write("/proc/sys/vm/drop_caches", "3"),
        "dropping caches",
    );
    verify(&wants, "after dropping the cache");
    let mut list = String::new();
    for want in &wants {
        let meta = must(fs::symlink_metadata(&want.path), "stat");
        list += &format!(
            "{} {:o} {} {} {} {} {}\n",
            want.path,
            want.mode,
            want.uid,
            want.gid,
            meta.mtime(),
            meta.mtime_nsec(),
            want.extra
        );
    }
    let path = format!("{ROOT}/META");
    must(fs::write(&path, list), "writing /meta/META");
    must(
        File::open(&path).and_then(|file| file.sync_all()),
        "fsync of /meta/META",
    );
}
