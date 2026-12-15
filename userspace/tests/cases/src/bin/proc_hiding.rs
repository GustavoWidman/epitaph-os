//! The options of a procfs mount that leave processes and system files out:
//! `hidepid=`, `gid=` and `subset=pid`.

use std::fs;

use cases::identity::{become_user, expect};
use cases::namespaces::*;
use cases::raw::*;
use cases::sys;

const PROC: &str = "/tmp/proc_hiding";
/// The user and group that look.
const VIEWER: u32 = 1234;
const GROUP: u32 = 4321;

/// A procfs at [`PROC`] with `options`.
fn mount_proc(options: &str, flags: u64) -> Result<u64, i32> {
    let (kind, place, options) = (text("proc"), text(PROC), text(options));
    let args = [at(&kind), at(&place), at(&kind), flags, at(&options)];
    call(Sys::mount, args)
}

/// Runs `look` as [`VIEWER`], in [`GROUP`] too if `member`.
fn viewer(member: bool, look: impl FnOnce()) {
    let child = sys::spawn(|| {
        let groups = [GROUP];
        become_user(VIEWER, VIEWER, &groups[..usize::from(member)]);
        look();
        0
    });
    expect(sys::wait(child), 0, "how the viewer ended");
}

/// What the caller meets at its own directory and at that of the first
/// process: whether there is one, what opening it gives, what a file in it
/// gives, and whether the root lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sight {
    found: Result<(), i32>,
    opened: Result<(), i32>,
    read: Result<(), i32>,
    listed: bool,
}

const ALL: Sight = Sight {
    found: Ok(()),
    opened: Ok(()),
    read: Ok(()),
    listed: true,
};

const CLOSED: Sight = Sight {
    opened: Err(EPERM),
    read: Err(EPERM),
    ..ALL
};

const GONE: Sight = Sight {
    found: Err(ENOENT),
    opened: Err(ENOENT),
    read: Err(ENOENT),
    listed: false,
};

fn names() -> Vec<String> {
    let entries = must(fs::read_dir(PROC), "the root of a procfs");
    entries
        .map(|entry| must(entry, "an entry").file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect()
}

fn sight(pid: i32) -> Sight {
    fn code<T>(result: std::io::Result<T>) -> Result<(), i32> {
        result
            .map(drop)
            .map_err(|error| error.raw_os_error().unwrap_or(0))
    }
    let directory = format!("{PROC}/{pid}");
    Sight {
        found: code(fs::metadata(&directory)),
        opened: code(fs::read_dir(&directory)),
        read: code(fs::read(format!("{directory}/stat"))),
        listed: names().contains(&pid.to_string()),
    }
}

/// Checks what a member of [`GROUP`] and somebody else see of the first
/// process under `options`.
fn check(options: &str, member: Sight, other: Sight) {
    must(mount_proc(options, 0), options);
    for (is_member, expected) in [(true, member), (false, other)] {
        viewer(is_member, || {
            let who = format!("with {options:?}, member {is_member}");
            expect(sight(1), expected, &who);
            let own = std::process::id() as i32;
            expect(sight(own), ALL, &format!("itself {who}"));
        });
    }
    expect(sight(1), ALL, &format!("root with {options:?}"));
    must(umount(PROC, 0), "umount");
}

fn hiding() {
    check("", ALL, ALL);
    check("hidepid=off", ALL, ALL);
    check("hidepid=noaccess", CLOSED, CLOSED);
    check("hidepid=1,gid=4321", ALL, CLOSED);
    check("hidepid=invisible", GONE, GONE);
    check("gid=4321,hidepid=2", ALL, GONE);
    check("hidepid=ptraceable,gid=4321", GONE, GONE);
    check("hidepid=4", GONE, GONE);
}

fn subset() {
    must(mount_proc("subset=pid", 0), "subset=pid");
    let names = names();
    let other = names.iter().find(|name| {
        !name.bytes().all(|byte| byte.is_ascii_digit())
            && !["self", "thread-self"].contains(&name.as_str())
    });
    expect(other, None, "what is not a process");
    expect(sight(1), ALL, "a process");
    for name in ["self", "self/mounts", "self/ns"] {
        let there = fs::metadata(format!("{PROC}/{name}")).is_ok();
        expect(there, true, name);
    }
    for name in ["mounts", "net", "sys", "meminfo", "sys/kernel"] {
        let there = fs::symlink_metadata(format!("{PROC}/{name}")).is_ok();
        expect(there, false, name);
    }
    must(umount(PROC, 0), "umount");
}

fn options() {
    for wrong in [
        "hidepid=3",
        "hidepid=none",
        "hidepid",
        "subset=all",
        "other=1",
    ] {
        expect(mount_proc(wrong, 0), Err(EINVAL), wrong);
    }
    let shown = |wanted: &str| {
        let table = must(fs::read_to_string("/proc/self/mounts"), "mounts");
        let line = table.lines().rfind(|line| line.contains(PROC));
        let options = line.and_then(|line| line.split(' ').nth(3));
        let options = options.unwrap_or_default();
        expect(options.ends_with(wanted), true, &format!("{options:?}"));
    };
    must(mount_proc("subset=pid,hidepid=2,gid=5", 0), "all of them");
    shown(",gid=5,hidepid=invisible,subset=pid");
    viewer(false, || expect(sight(1), GONE, "before the remount"));
    must(mount_proc("hidepid=0", MS_REMOUNT), "a remount");
    shown(",gid=5,subset=pid");
    viewer(false, || expect(sight(1), ALL, "after it"));
    must(umount(PROC, 0), "umount");
}

fn main() {
    must(fs::create_dir_all(PROC), "a directory");
    inside(0, || {
        hiding();
        subset();
        options();
    });
    must(fs::remove_dir(PROC), "to clean up");
}
