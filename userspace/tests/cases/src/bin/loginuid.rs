//! An audit login follows a task through fork and exec. A new login in
//! one task leaves its parent and the other threads alone.

use std::fs;
use std::io::{Read, Seek, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::process::Command;

use cases::identity::{cap, capset, isolated, must, CAP_AUDIT_CONTROL};
use cases::namespaces::{unshare, CLONE_NEWUSER};
use cases::raw::{call, Sys, EINVAL, EPERM, ERANGE};

const LOGIN: &str = "/proc/self/loginuid";
const UNSET: u32 = u32::MAX;

fn login(dir: &str) -> (u32, u32) {
    let read = |name: &str, mode| {
        let path = format!("{dir}/{name}");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, mode);
        fs::read_to_string(path).unwrap().parse().unwrap()
    };
    (read("loginuid", 0o644), read("sessionid", 0o444))
}

fn refused(path: &str, text: &str, errno: i32) {
    let error = fs::write(path, text).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(errno), "{path} <- {text:?}");
}

fn main() {
    assert_eq!(login("/proc/self"), (UNSET, UNSET));
    for bad in ["-1", " 3", "0x10", "3\n\n"] {
        refused(LOGIN, bad, EINVAL);
    }
    refused(LOGIN, "4294967296", ERANGE);
    assert!(fs::write("/proc/self/sessionid", "1").is_err());

    // The namespace of the open file supplies the names for user IDs.
    isolated(|| {
        let mut outside = fs::File::open(LOGIN).unwrap();
        must(unshare(CLONE_NEWUSER), "unshare");
        fs::write("/proc/self/uid_map", "7 0 1\n").unwrap();
        refused(LOGIN, "8", EINVAL);
        fs::write(LOGIN, "7").unwrap();
        assert_eq!(login("/proc/self").0, 7);
        let mut uid = String::new();
        outside.read_to_string(&mut uid).unwrap();
        assert_eq!(uid, "0");
        refused(LOGIN, "7", EPERM);
    });

    // pam_loginuid checks the old login before writing the new one.
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(LOGIN)
        .unwrap();
    let mut old = String::new();
    file.read_to_string(&mut old).unwrap();
    assert_eq!(old, "4294967295");
    file.rewind().unwrap();
    file.set_len(0).unwrap();
    file.write_all(b"+01000\n").unwrap();
    assert_eq!(file.stream_position().unwrap(), 0);
    let partial = file.write_at(b"1", 1).unwrap_err();
    assert_eq!(partial.raw_os_error(), Some(EINVAL));
    let first = login("/proc/self");
    assert_eq!(first.0, 1000);
    assert_ne!(first.1, UNSET);

    let parent = std::process::id();
    isolated(|| {
        assert_eq!(login("/proc/self"), first);
        refused(&format!("/proc/{parent}/loginuid"), "1", EPERM);
        let audit = cap(CAP_AUDIT_CONTROL);
        capset(0, audit, 0).unwrap();
        refused(LOGIN, "1001", EPERM);
        refused(LOGIN, "4294967295", EPERM);
        assert_eq!(login("/proc/self"), first);
        capset(audit, audit, 0).unwrap();
        fs::write(LOGIN, "1001").unwrap();
        let second = login("/proc/self");
        assert_eq!(second, (1001, first.1 + 1));
        fs::write(LOGIN, "4294967295").unwrap();
        assert_eq!(login("/proc/self"), (UNSET, UNSET));
        capset(0, 0, 0).unwrap();
        fs::write(LOGIN, "0").unwrap();
        assert_eq!(login("/proc/self"), (0, second.1 + 1));
    });

    std::thread::spawn(move || {
        let tid = call(Sys::gettid, []).unwrap();
        let dir = format!("/proc/self/task/{tid}");
        assert_eq!(login(&dir), first);
        refused(LOGIN, "1", EPERM);
        fs::write(format!("{dir}/loginuid"), "1000").unwrap();
        assert_ne!(login(&dir).1, first.1);
        assert_eq!(login("/proc/self"), first);
    })
    .join()
    .unwrap();

    let child = Command::new("/bin/cat")
        .args([LOGIN, "/proc/self/sessionid"])
        .output()
        .unwrap();
    assert!(child.status.success());
    assert_eq!(child.stdout, format!("1000{}", first.1).as_bytes());
}
