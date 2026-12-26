//! Bind mounts, what holds for one mount only, and the tables of mounts in
//! `/proc`.

use std::fmt::Display;
use std::fs;
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use cases::identity::expect;
use cases::memory::{Region, MAP_SHARED, PAGE, PROT_RW};
use cases::namespaces::{turns, unshare, CLONE_NEWNS};
use cases::net::poll_one;
use cases::raw::{at, call, text, Sys, CWD, EACCES, EBUSY, EINVAL, EPERM, EROFS};
use cases::{fail, sys};

const MS_RDONLY: u64 = 1;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_REC: u64 = 16384;
const MS_PRIVATE: u64 = 1 << 18;
const MNT_DETACH: u64 = 2;
const POLLIN: i16 = 1;
const POLLPRI: i16 = 2;
const POLLERR: i16 = 8;

const HERE: &str = "/tmp/mounts";

fn must<T>(result: Result<T, impl Display>, what: &str) -> T {
    result.unwrap_or_else(|err| fail(format!("{what} failed: {err}")))
}

fn path(name: &str) -> String {
    format!("{HERE}/{name}")
}

fn mount(source: &str, target: &str, kind: &str, flags: u64) -> Result<u64, i32> {
    mount_with(source, target, kind, flags, "")
}

fn mount_with(
    source: &str,
    target: &str,
    kind: &str,
    flags: u64,
    options: &str,
) -> Result<u64, i32> {
    let (source, target, kind) = (text(source), text(target), text(kind));
    let options = text(options);
    let args = [at(&source), at(&target), at(&kind), flags, at(&options)];
    call(Sys::mount, args)
}

fn bind(from: &str, to: &str, flags: u64) {
    must(mount(from, to, "", MS_BIND | flags), "a bind mount");
}

fn unmount(target: &str) {
    let path = text(target);
    must(call(Sys::umount2, [at(&path), MNT_DETACH]), "umount");
}

fn read(name: &str) -> String {
    must(fs::read_to_string(path(name)), name)
}

/// The fields of `/proc/self/mountinfo` for the mount on `name`: its id, its
/// parent's, the part of the filesystem it shows and its options.
fn info(name: &str) -> Option<(u64, u64, String, String)> {
    let table = must(fs::read_to_string("/proc/self/mountinfo"), "mountinfo");
    let line = table
        .lines()
        .rfind(|line| line.split(' ').nth(4) == Some(&path(name)))?;
    let fields: Vec<&str> = line.split(' ').collect();
    let number = |index: usize| must(fields[index].parse(), "a mount id");
    Some((number(0), number(1), fields[3].into(), fields[5].into()))
}

fn writes(name: &str) -> Result<(), i32> {
    fs::write(path(name), "written").map_err(|err| err.raw_os_error().unwrap_or(0))
}

/// `MS_REC` says something of a bind mount and of a propagation. Container
/// runtimes leave it in the flags of a new mount too.
fn needless_flag() {
    let new = mount("none", &path("shown"), "tmpfs", MS_REC | MS_NOEXEC);
    must(new, "a tmpfs with MS_REC");
    unmount(&path("shown"));
}

fn directories() {
    bind(&path("tree/sub"), &path("shown"), 0);
    expect(read("shown/file"), "in sub".into(), "a bound file");
    expect(writes("shown/new"), Ok(()), "a write through it");
    expect(read("tree/sub/new"), "written".into(), "its source");
    let (_, _, part, _) = must(info("shown").ok_or("none"), "its mountinfo");
    expect(part, "/tree/sub".into(), "the part a bind mount shows");

    // Only the bind mount becomes read-only.
    let flags = MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOEXEC;
    must(mount("", &path("shown"), "", flags), "a read-only remount");
    expect(writes("shown/new"), Err(EROFS), "a read-only bind mount");
    let removed = fs::remove_file(path("shown/new")).map_err(|err| err.raw_os_error());
    expect(removed, Err(Some(EROFS)), "a removal there");
    expect(writes("tree/sub/new"), Ok(()), "its source still");
    let (_, _, _, options) = must(info("shown").ok_or("none"), "its mountinfo");
    let held = options.starts_with("ro,") && options.contains(",noexec");
    expect(held, true, "its options");
    unmount(&path("shown"));
    expect(info("shown"), None, "the table without it");
    expect(read("tree/sub/file"), "in sub".into(), "the source after");
}

/// `access` finds no program on a mount that runs none, whatever the mode of
/// the file says, and before it says that nothing can be written there.
fn programs() {
    const X_OK: u64 = 1;
    const W_OK: u64 = 2;
    let may = |name: &str, mode: u64| {
        let name = text(&path(name));
        call(Sys::faccessat2, [CWD, at(&name), mode, 0]).map(drop)
    };
    let mode = fs::Permissions::from_mode(0o755);
    must(fs::set_permissions(path("tree/sub/file"), mode), "chmod");
    bind(&path("tree/sub"), &path("shown"), 0);
    expect(may("shown/file", X_OK), Ok(()), "a program");
    let flags = MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOEXEC;
    must(mount("", &path("shown"), "", flags), "a remount");
    expect(may("shown/file", X_OK), Err(EACCES), "none there");
    expect(may("shown/file", X_OK | W_OK), Err(EACCES), "nor to write");
    expect(may("shown/file", W_OK), Err(EROFS), "a write there");
    expect(may("shown", X_OK), Ok(()), "a directory there");
    expect(may("tree/sub/file", X_OK), Ok(()), "a program still");
    unmount(&path("shown"));
}

fn files() {
    must(fs::write(path("plain"), "covered"), "a file");
    let wrong = mount(&path("tree"), &path("plain"), "", MS_BIND);
    expect(wrong, Err(20), "a directory on a file");
    bind(&path("tree/sub/file"), &path("plain"), 0);
    expect(read("plain"), "in sub".into(), "a file on a file");
    let busy = fs::remove_file(path("plain")).map_err(|err| err.kind());
    expect(busy, Err(ErrorKind::ResourceBusy), "the removal of a mount");
    unmount(&path("plain"));
    expect(read("plain"), "covered".into(), "the file under it");
}

fn trees() {
    must(
        mount("tmpfs", &path("tree/inner"), "tmpfs", 0),
        "a mount in it",
    );
    must(fs::write(path("tree/inner/deep"), "deep"), "a file in it");
    bind(&path("tree"), &path("shown"), 0);
    let alone = fs::exists(path("shown/inner/deep")).map_err(|err| err.kind());
    expect(alone, Ok(false), "what is mounted in a bound tree");
    unmount(&path("shown"));

    bind(&path("tree"), &path("shown"), MS_REC);
    expect(read("shown/inner/deep"), "deep".into(), "a recursive bind");
    let (id, _, _, _) = must(info("shown").ok_or("none"), "its mountinfo");
    let (_, parent, _, _) = must(info("shown/inner").ok_or("none"), "the copy's");
    expect(parent, id, "the parent of the copy");
    unmount(&path("shown"));
    expect(
        read("tree/inner/deep"),
        "deep".into(),
        "the mount it copied",
    );
    unmount(&path("tree/inner"));
}

/// A directory open in a bind mount that moves out of what it shows.
fn moved_away() {
    must(fs::create_dir(path("tree/sub/walker")), "mkdir");
    bind(&path("tree/sub"), &path("shown"), 0);
    let inside = must(fs::File::open(path("shown/walker")), "open");
    must(
        fs::rename(path("tree/sub/walker"), path("tree/walker")),
        "rename",
    );
    let link = format!("/proc/self/fd/{}", inside.as_raw_fd());
    let name = must(fs::read_link(link), "its name");
    let outside = !name.starts_with(path("shown"));
    expect(outside, true, "that it has no name in the mount");
    must(fs::remove_dir(path("tree/walker")), "rmdir");
    drop(inside);
    unmount(&path("shown"));
}

/// A reader of either table hears of a change once.
fn watched() {
    for table in ["mountinfo", "mounts"] {
        let file = must(fs::File::open(format!("/proc/self/{table}")), table);
        let ask = || must(poll_one(&file, POLLIN | POLLPRI, 0), "poll");
        expect(ask(), POLLIN, "a table that did not change");
        must(
            mount("tmpfs", &path("shown"), "tmpfs", 0),
            "a mount to notice",
        );
        expect(ask(), POLLIN | POLLPRI | POLLERR, "a table that changed");
        expect(ask(), POLLIN, "the same change again");
        unmount(&path("shown"));
        expect(ask(), POLLIN | POLLPRI | POLLERR, "the table after umount");
    }
}

/// The table of another process tells of the mounts that this one sees.
fn watched_of_another() {
    let shown = path("shown");
    let mount_here = || must(mount("tmpfs", &shown, "tmpfs", 0), "a mount to notice");
    let (here, there) = turns();
    let pid = sys::spawn(|| {
        must(unshare(CLONE_NEWNS), "a mount namespace");
        must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
        there.pass();
        mount_here();
        there.give();
        // The other looks at it as long as there is this one.
        there.take();
        0
    });
    here.take();
    let table = format!("/proc/{pid}/mountinfo");
    let file = must(fs::File::open(&table), &table);
    let ask = || must(poll_one(&file, POLLIN | POLLPRI, 0), "poll");
    mount_here();
    expect(ask(), POLLIN, "a mount of the caller alone");
    unmount(&shown);
    here.pass();
    expect(ask(), POLLIN | POLLPRI | POLLERR, "one of the other");
    expect(ask(), POLLIN, "the same change again");
    here.give();
    expect(sys::exit_code(sys::wait(pid)), Some(0), "its end");
}

/// A mount that moves keeps its place in the table.
fn in_order() {
    must(mount("tmpfs", &path("shown"), "tmpfs", 0), "the first");
    must(mount("tmpfs", &path("tree/sub"), "tmpfs", 0), "the second");
    let moved = mount(&path("shown"), &path("tree/inner"), "", MS_MOVE);
    must(moved, "a move");
    let table = must(fs::read_to_string("/proc/self/mountinfo"), "mountinfo");
    let line = |name: &str| {
        let on = |line: &str| line.split(' ').nth(4) == Some(&path(name));
        table.lines().position(on)
    };
    let (first, second) = (line("tree/inner"), line("tree/sub"));
    let in_order = first.is_some() && first < second;
    expect(in_order, true, "that the older one is first");
    unmount(&path("tree/inner"));
    unmount(&path("tree/sub"));
}

/// Reading the mount table does not make the mounts in it busy.
fn listed() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let place = path("shown");
    let target = text(&place);
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                must(fs::read("/proc/self/mountinfo"), "mountinfo");
            }
        });
        for _ in 0..128 {
            bind(&path("tree/sub"), &place, 0);
            must(call(Sys::umount2, [at(&target), 0]), "unmount while listed");
        }
        done.store(true, Ordering::Relaxed);
    });
}

/// The filesystem the kernel unpacks an initramfs into has no rule for access
/// times, which is `strictatime`; mounts made by a system call get `relatime`.
fn access_times() {
    let shown = must(fs::read_to_string("/proc/mounts"), "/proc/mounts");
    let relatime = |place: &str| {
        let mut lines = shown
            .lines()
            .map(|line| line.split(' ').collect::<Vec<_>>());
        let line = lines.rfind(|line| line[1] == place);
        let line = line.unwrap_or_else(|| fail(format!("no {place} in {shown}")));
        (
            line[0].starts_with("/dev/"),
            line[3].split(',').any(|flag| flag == "relatime"),
        )
    };
    let (on_disk, root) = relatime("/");
    expect(root, on_disk, "relatime of the root");
    expect(relatime(HERE), (false, true), "relatime of a mount");
}

/// A tmpfs gives its root the owner and the permissions its options say.
fn owned() {
    let place = path("shown");
    let root = || {
        let found = must(fs::metadata(&place), "stat");
        (found.mode() & 0o7777, found.uid(), found.gid())
    };
    must(mount("tmpfs", &place, "tmpfs", 0), "a tmpfs");
    expect(root(), (0o1777, 0, 0), "the root without options");
    unmount(&place);
    let options = "mode=0750,uid=12,gid=34,size=1m";
    must(
        mount_with("tmpfs", &place, "tmpfs", 0, options),
        "a tmpfs with options",
    );
    expect(root(), (0o750, 12, 34), "the root with options");
    let shown = must(fs::read_to_string("/proc/mounts"), "/proc/mounts");
    let line = shown.lines().find(|line| line.contains(&place));
    let has = |part: &str| line.is_some_and(|line| line.contains(part));
    if !has("mode=750,uid=12,gid=34") {
        fail(format!("/proc/mounts shows {line:?}"));
    }
    unmount(&place);
    let wrong = mount_with("tmpfs", &place, "tmpfs", 0, "mode=rwx");
    expect(wrong, Err(EINVAL), "a mode that is none");
    let unknown = mount_with("tmpfs", &place, "tmpfs", 0, "colour=red");
    expect(unknown, Err(EINVAL), "an option tmpfs does not have");
}

/// A filesystem there is one of is not mounted on top of itself.
fn twice() {
    let place = path("shown");
    for kind in ["sysfs", "cgroup2"] {
        must(mount("none", &place, kind, 0), kind);
        expect(mount("none", &place, kind, 0), Err(EBUSY), kind);
        must(mount("tmpfs", &place, "tmpfs", 0), "a tmpfs over it");
        must(mount("none", &place, kind, 0), "one over the tmpfs");
        for _ in 0..3 {
            unmount(&place);
        }
    }
    must(mount("tmpfs", &place, "tmpfs", 0), "a tmpfs");
    must(mount("tmpfs", &place, "tmpfs", 0), "another tmpfs");
    unmount(&place);
    unmount(&place);
}

/// What a file open for writing was opened through does not become read-only,
/// and neither does the filesystem.
fn written() {
    let (one, other) = (path("shown"), path("other"));
    let file = format!("{one}/file");
    must(mount("tmpfs", &one, "tmpfs", 0), "a tmpfs");
    must(fs::create_dir(&other), "mkdir");
    bind(&one, &other, 0);
    let alone = |target: &str, flags| mount("", target, "", MS_BIND | MS_REMOUNT | flags).err();
    let whole = |flags| mount("", &other, "", MS_REMOUNT | flags).err();
    let refuses = |by: &str| {
        expect(alone(&one, MS_RDONLY), Some(EBUSY), by);
        expect(whole(MS_RDONLY), Some(EBUSY), by);
        expect(alone(&other, MS_RDONLY), None, "the other mount");
        expect(alone(&other, 0), None, "the other mount again");
        expect(writes("shown/more"), Ok(()), "a write meanwhile");
    };

    let open = must(fs::File::create(&file), "a file");
    let again = must(open.try_clone(), "a copy of the descriptor");
    refuses("a file open for writing");
    drop(open);
    refuses("the copy of its descriptor");
    must(again.set_len(PAGE as u64), "truncate");
    drop(again);

    let both = must(
        fs::OpenOptions::new().read(true).write(true).open(&file),
        "open",
    );
    let mapping = Region::map(1, PROT_RW, MAP_SHARED, both.as_raw_fd());
    let mapping = must(mapping, "mmap");
    drop(both);
    refuses("a mapping of a file that is closed");
    drop(mapping);

    // None of these changes a file of the filesystem.
    let fifo = text(&format!("{one}/fifo"));
    must(call(Sys::mknodat, [CWD, at(&fifo), 0o10600, 0]), "a FIFO");
    let pipe = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("{one}/fifo"));
    let opened = [pipe, fs::File::open(&file), fs::File::open(&one)];
    let opened = opened.map(|file| must(file, "open"));
    expect(alone(&one, MS_RDONLY), None, "a read-only mount");
    expect(alone(&one, 0), None, "a mount to write through");
    expect(whole(MS_RDONLY), None, "a read-only filesystem");
    for place in [&file, &format!("{other}/file")] {
        let refused = fs::OpenOptions::new().write(true).open(place);
        let refused = refused.err().and_then(|err| err.raw_os_error());
        expect(refused, Some(EROFS), "opening it to write");
    }
    expect(whole(MS_RDONLY), None, "a read-only filesystem once more");
    expect(whole(0), None, "a filesystem to write to");
    drop(opened);
    unmount(&other);
    unmount(&one);
    must(fs::remove_dir(&other), "rmdir");
}

/// What covers a file or directory of a proc stays there for whoever comes
/// by, though proc makes its files anew for each of them.
fn over_proc() {
    let place = path("shown");
    must(mount("proc", &place, "proc", 0), "a proc");
    let sys = format!("{place}/sys");
    let setting = format!("{sys}/vm/max_map_count");
    let value = must(fs::read_to_string(&setting), "a setting");
    bind(&sys, &sys, 0);
    let flags = MS_BIND | MS_REMOUNT | MS_RDONLY;
    must(mount("", &sys, "", flags), "a remount");
    let refused = fs::write(&setting, &value).map_err(|err| err.raw_os_error());
    expect(refused, Err(Some(EROFS)), "a write to what is read-only");
    for name in ["version", "1/status"] {
        let covered = format!("{place}/{name}");
        bind("/dev/null", &covered, 0);
        let read = must(fs::read_to_string(&covered), "a covered file");
        expect(&*read, "", "what covers it");
        unmount(&covered);
        expect(must(fs::read(&covered), name).is_empty(), false, name);
    }
    unmount(&sys);
    must(fs::write(&setting, &value), "a write to the setting");
    unmount(&place);
}

fn main() {
    cases::identity::isolated(|| {
        cases::identity::become_user(1000, 1000, &[]);
        let refused = mount("/tmp", "/tmp", "", MS_BIND);
        expect(refused, Err(EPERM), "a user's mount");
    });
    must(fs::create_dir_all(HERE), "mkdir");
    must(mount("tmpfs", HERE, "tmpfs", 0), "a place for the test");
    must(
        mount("", HERE, "", MS_PRIVATE | MS_REC),
        "a private subtree",
    );
    for name in ["tree/sub", "tree/inner", "shown"] {
        must(fs::create_dir_all(path(name)), "mkdir");
    }
    must(fs::write(path("tree/sub/file"), "in sub"), "a file");
    directories();
    programs();
    needless_flag();
    files();
    trees();
    moved_away();
    watched();
    watched_of_another();
    in_order();
    listed();
    owned();
    access_times();
    twice();
    over_proc();
    written();
    unmount(HERE);
    let _ = fs::remove_dir(HERE);
}
