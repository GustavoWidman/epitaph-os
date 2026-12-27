use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use cases::identity::{all_caps, become_user, become_user_with, cap, capset, expect, isolated};
use cases::identity::{CAP_SYS_ADMIN, USER};
use cases::namespaces::{map_to_root, mount, must, umount, unshare, CLONE_NEWUSER, MS_BIND};
use cases::pseudo::Mount;
use cases::raw::{call, Sys, EACCES, EINVAL, EPERM};
use cases::turns::is_epitaph;

const PR_SET_DUMPABLE: u64 = 4;

fn main() {
    cases::namespaces::with_sys(|| {
        assert!(Path::new("/sys/kernel/debug").is_dir());
        let fs = Mount::new("debugfs", 0x64626720, 0o700, 4096);
        fs.open("unknown=1").unwrap();
        fs.close();
        fs.tracing();

        fs.open("").unwrap();
        provoke_crash(Path::new(&fs.path));
        fs.close();
    });
}

/// The kernel names the crashes that it can be asked for, and refuses others.
/// Linux has them with `CONFIG_LKDTM` alone.
fn provoke_crash(debugfs: &Path) {
    let dir = debugfs.join("provoke-crash");
    if !is_epitaph() && !dir.exists() {
        return;
    }
    let listed = |dir: &Path, name: &str| {
        fs::read_dir(dir)
            .unwrap()
            .any(|entry| entry.unwrap().file_name() == name)
    };
    assert!(listed(debugfs, "provoke-crash"));
    assert!(listed(&dir, "DIRECT"));
    let direct = dir.join("DIRECT");
    let stat = fs::metadata(&direct).unwrap();
    assert_eq!((stat.mode(), stat.uid(), stat.gid()), (0o100644, 0, 0));
    let mode = || fs::metadata(&direct).unwrap().mode() & 0o7777;
    let set = |mode| fs::set_permissions(&direct, fs::Permissions::from_mode(mode)).unwrap();
    set(0o600);
    assert_eq!(mode(), 0o600, "the mode after a chmod");
    set(0o644);
    let text = fs::read_to_string(&direct).unwrap();
    assert!(text.starts_with("Available crash types:\n"), "{text}");
    for name in ["PANIC", "SOFTLOCKUP", "HARDLOCKUP", "SPINLOCKUP"] {
        assert!(text.lines().any(|line| line == name), "{name}: {text}");
    }
    let file = must(File::create(&direct), "DIRECT as a shell opens it");
    for name in ["NOTHING\n", "panic\n", "PANI"] {
        asks(&file, name, EINVAL, "root");
    }
    if is_epitaph() {
        who_may_crash(&dir, &file);
    }
}

fn asks(mut file: &File, name: &str, want: i32, who: &str) {
    let error = file.write(name.as_bytes()).err();
    let error = error.and_then(|err| err.raw_os_error());
    expect(error, Some(want), &format!("{who} writes {name:?}"));
}

/// A descriptor or a bind mount gives nobody the say of who administers the
/// whole system. A name that there is not shows that without a crash.
fn who_may_crash(dir: &Path, file: &File) {
    const SHOWN: &str = "/tmp/provoke-crash";
    must(fs::create_dir_all(SHOWN), SHOWN);
    must(
        mount(dir.to_str().unwrap(), SHOWN, "", MS_BIND),
        "a bind mount",
    );
    let open = || File::create(format!("{SHOWN}/DIRECT"));
    let refused = |who: &str| {
        let error = open().err().and_then(|err| err.raw_os_error());
        expect(error, Some(EACCES), &format!("{who} opens DIRECT"));
        asks(file, "NOTHING", EPERM, who);
    };
    isolated(|| {
        become_user(USER, USER, &[]);
        refused("a user");
        // It may write its own maps again.
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "dumpable");
        must(unshare(CLONE_NEWUSER), "unshare");
        map_to_root(USER, USER);
        refused("a user who is root of a user namespace");
    });
    isolated(|| {
        must(unshare(CLONE_NEWUSER), "unshare");
        map_to_root(0, 0);
        let who = "root of a user namespace";
        asks(&must(open(), "DIRECT"), "NOTHING", EPERM, who);
        asks(file, "NOTHING", EPERM, who);
    });
    let without = all_caps() & !cap(CAP_SYS_ADMIN);
    isolated(|| {
        must(capset(without, without, 0), "capset");
        asks(
            &must(open(), "DIRECT"),
            "NOTHING",
            EPERM,
            "root without the capability",
        );
    });
    isolated(|| {
        become_user_with(USER, USER, &[], cap(CAP_SYS_ADMIN));
        asks(file, "NOTHING", EINVAL, "a user with the capability");
    });
    must(umount(SHOWN, 0), "umount");
}
