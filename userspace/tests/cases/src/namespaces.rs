//! What the tests of namespaces share: entering them, mounting in them and
//! reading what `/proc` says of them.

use std::fs;

use super::identity::isolated;
use super::raw::{at, call, text, Sys, CWD};
use super::{fail, sys};

pub const CLONE_NEWTIME: u64 = 0x80;
pub const CLONE_VM: u64 = 0x100;
pub const CLONE_FS: u64 = 0x200;
pub const CLONE_NEWNS: u64 = 0x2_0000;
pub const CLONE_NEWCGROUP: u64 = 0x200_0000;
pub const CLONE_NEWUTS: u64 = 0x400_0000;
pub const CLONE_NEWIPC: u64 = 0x800_0000;
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
pub const CLONE_NEWPID: u64 = 0x2000_0000;
pub const CLONE_NEWNET: u64 = 0x4000_0000;

pub const MS_RDONLY: u64 = 1;
pub const MS_NOSUID: u64 = 2;
pub const MS_NODEV: u64 = 4;
pub const MS_REMOUNT: u64 = 32;
pub const MS_BIND: u64 = 4096;
pub const MS_MOVE: u64 = 8192;
pub const MS_REC: u64 = 16384;
pub const MS_UNBINDABLE: u64 = 1 << 17;
pub const MS_PRIVATE: u64 = 1 << 18;
pub const MS_SLAVE: u64 = 1 << 19;
pub const MS_SHARED: u64 = 1 << 20;
pub const MNT_DETACH: u64 = 2;

/// The result of a call that must work; fails the test, naming `what`.
pub fn must<T>(result: Result<T, impl std::fmt::Display>, what: &str) -> T {
    result.unwrap_or_else(|err| fail(format!("{what} failed: {err}")))
}

pub fn unshare(flags: u64) -> Result<u64, i32> {
    call(Sys::unshare, [flags])
}

/// `listns`: the first `count` namespaces after the one with the ID `after`,
/// of these kinds, or all for 0, and of the user namespace `owner`, or any for 0.
pub fn listns(after: u64, kind: u64, owner: u64, count: usize) -> Result<Vec<u64>, i32> {
    let request = [32, after, kind, owner];
    let mut ids = vec![0; count];
    let n = call(
        Sys::listns,
        [
            request.as_ptr() as u64,
            ids.as_mut_ptr() as u64,
            count as u64,
            0,
        ],
    )?;
    ids.truncate(n as usize);
    Ok(ids)
}

/// Runs `body` in a child that is in new namespaces of the kinds `flags`
/// asks for, with no mount of it shared with the test's.
pub fn inside(flags: u64, body: impl FnOnce()) {
    isolated(|| {
        must(unshare(flags | CLONE_NEWNS), "unshare");
        must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
        body();
    });
}

/// Runs `body` in a child that has `/sys`, where no other process sees it.
pub fn with_sys(body: impl FnOnce()) {
    inside(0, || {
        must(fs::create_dir_all("/sys"), "/sys");
        // The same filesystem cannot be mounted twice on one place, and the
        // machine may have it there already.
        let _ = umount("/sys", MNT_DETACH);
        must(mount("sysfs", "/sys", "sysfs", 0), "a mount of sysfs");
        body();
    });
}

/// The end of one of two processes that take turns.
pub struct Turn {
    read: i32,
    write: i32,
}

/// The two ends, one for each process.
pub fn turns() -> (Turn, Turn) {
    let (to, from) = (sys::pipe_pair(), sys::pipe_pair());
    (
        Turn {
            read: from.0,
            write: to.1,
        },
        Turn {
            read: to.0,
            write: from.1,
        },
    )
}

impl Turn {
    /// Lets the other go on.
    pub fn give(&self) {
        must(sys::write_all(self.write, b"."), "a turn");
    }

    /// Waits until the other lets this one go on.
    pub fn take(&self) {
        let mut byte = 0u8;
        // SAFETY: `byte` has room for the one read.
        if unsafe { sys::read(self.read, (&raw mut byte).cast(), 1) } != 1 {
            fail("the other process is gone");
        }
    }

    /// One turn of the other.
    pub fn pass(&self) {
        self.give();
        self.take();
    }
}

/// Writes `text` to `/proc/<process>/<file>` in one call.
pub fn put(process: &str, file: &str, text: &str) -> Result<(), i32> {
    let path = format!("/proc/{process}/{file}");
    let open = fs::OpenOptions::new().write(true).open(path);
    let done = open.and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()));
    done.map_err(|err| err.raw_os_error().unwrap_or(0))
}

/// Makes the calling process, which is user `uid` and in group `gid`
/// outside, root of the user namespace it made.
pub fn map_to_root(uid: u32, gid: u32) {
    must(put("self", "setgroups", "deny"), "deny");
    must(put("self", "gid_map", &format!("0 {gid} 1")), "gid_map");
    must(put("self", "uid_map", &format!("0 {uid} 1")), "uid_map");
}

/// What `/proc/<process>/<file>` reads, with one space for each run of
/// them.
pub fn get(process: &str, file: &str) -> String {
    let text = must(fs::read_to_string(format!("/proc/{process}/{file}")), file);
    let line = |line: &str| line.split_whitespace().collect::<Vec<_>>().join(" ") + "\n";
    text.lines().map(line).collect()
}

pub fn mount(source: &str, target: &str, kind: &str, flags: u64) -> Result<u64, i32> {
    let (source, target, kind) = (text(source), text(target), text(kind));
    let args = [at(&source), at(&target), at(&kind), flags, 0];
    call(Sys::mount, args)
}

pub fn umount(target: &str, flags: u64) -> Result<u64, i32> {
    let target = text(target);
    call(Sys::umount2, [at(&target), flags])
}

pub fn pivot_root(new: &str, old: &str) -> Result<u64, i32> {
    let (new, old) = (text(new), text(old));
    call(Sys::pivot_root, [at(&new), at(&old)])
}

/// `setns` into the namespace whose file `path` names.
pub fn enter(path: &str, kind: u64) -> Result<u64, i32> {
    let file = must(fs::File::open(path), path);
    call(
        Sys::setns,
        [std::os::fd::AsRawFd::as_raw_fd(&file) as u64, kind],
    )
}

/// What the link of `/proc/<process>/ns` for `kind` reads.
pub fn namespace(process: &str, kind: &str) -> String {
    let link = must(
        fs::read_link(format!("/proc/{process}/ns/{kind}")),
        "a link",
    );
    link.to_string_lossy().into_owned()
}

/// `open` with `O_PATH`.
pub fn open_path(path: &str) -> u64 {
    const O_PATH: u64 = 0o10000000;
    let path = text(path);
    must(call(Sys::openat, [CWD, at(&path), O_PATH]), "O_PATH")
}

/// A line of `/proc/<process>/mountinfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub id: u64,
    pub parent: u64,
    /// The part of the filesystem it shows.
    pub part: String,
    pub at: String,
    pub options: String,
    pub shared: Option<u64>,
    pub master: Option<u64>,
    pub unbindable: bool,
    pub kind: String,
}

pub fn mounts_of(process: &str) -> Vec<Mount> {
    let table = fs::read_to_string(format!("/proc/{process}/mountinfo"));
    must(table, "mountinfo").lines().map(parse).collect()
}

/// The last mount on `at` the caller sees.
pub fn mount_at(at: &str) -> Option<Mount> {
    let mounts = mounts_of("self");
    mounts.into_iter().rfind(|mount| mount.at == at)
}

fn parse(line: &str) -> Mount {
    let wrong = || -> ! { fail(format!("mountinfo has the line {line:?}")) };
    let Some((own, filesystem)) = line.split_once(" - ") else {
        wrong()
    };
    let fields: Vec<&str> = own.split(' ').collect();
    if fields.len() < 6 {
        wrong()
    }
    let number = |text: &str| text.parse().unwrap_or_else(|_| wrong());
    let tag = |name: &str| {
        let found = fields[6..]
            .iter()
            .find_map(|field| field.strip_prefix(name));
        found.map(number)
    };
    Mount {
        id: number(fields[0]),
        parent: number(fields[1]),
        part: fields[3].into(),
        at: fields[4].into(),
        options: fields[5].into(),
        shared: tag("shared:"),
        master: tag("master:"),
        unbindable: fields[6..].contains(&"unbindable"),
        kind: filesystem.split(' ').next().unwrap_or_default().into(),
    }
}
