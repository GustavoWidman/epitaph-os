//! When a read moves the access time of a file on the disk or a tmpfs, a
//! listing that of a directory and a walk that follows it that of a symlink:
//! only if the file changed since the last one, or that was a day ago. With
//! `strictatime` every read does, and with `noatime` none. The root on a disk
//! has `relatime`. Of an overlay, the time of the upper file moves.
use std::fs::{self, File, FileTimes};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, FileExt, OpenOptionsExt, PermissionsExt};
use std::thread::sleep;
use std::time::{Duration, SystemTime};

use cases::identity::{expect, must};
use cases::namespaces::{inside, mount, MS_BIND, MS_RDONLY, MS_REMOUNT};
use cases::overlays::{names, Layers};
use cases::raw::{at, call, text, Sys, CWD};

const O_NOATIME: i32 = 0o1000000;
const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
const FS_NOATIME_FL: u32 = 0x80;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const UTIME_OMIT: i64 = (1 << 30) - 2;
const MS_NOATIME: u64 = 1024;
const MS_NODIRATIME: u64 = 2048;
const MS_RELATIME: u64 = 1 << 21;
const MS_STRICTATIME: u64 = 1 << 24;
/// Longer than the clock takes for a step of the times.
const STEP: Duration = Duration::from_millis(20);

fn main() {
    let mounts = must(fs::read_to_string("/proc/mounts"), "/proc/mounts");
    let root = mounts
        .lines()
        .rfind(|line| line.split(' ').nth(1) == Some("/"));
    let flags = root.and_then(|line| line.split(' ').nth(3)).unwrap_or("");
    let relatime = flags.split(',').any(|flag| flag == "relatime");
    expect(
        relatime,
        true,
        &format!("relatime among the root's {flags}"),
    );

    let path = "/access-times";
    let mut options = File::options();
    options.read(true).write(true);
    let file = must(options.clone().create_new(true).open(path), "create");
    must(file.write_all_at(b"first", 0), "write");
    let accessed = || must(must(file.metadata(), "stat").accessed(), "atime");
    let set = |time| must(file.set_times(FileTimes::new().set_accessed(time)), "utime");
    let moves = |by: &File, want: bool, what: &str| {
        let before = accessed();
        sleep(STEP);
        must(by.read_at(&mut [0; 4], 0), "read");
        expect(accessed() > before, want, what);
    };

    moves(&file, true, "the first read after a write");
    for _ in 0..3 {
        moves(&file, false, "another read");
    }
    must(file.write_all_at(b"again", 0), "write");
    moves(&file, true, "a read after a write");
    moves(&file, false, "the read after it");
    must(file.sync_all(), "fsync");
    moves(&file, false, "a read after the writeback");
    must(file.set_len(3), "truncate");
    moves(&file, true, "a read after a truncate");

    let now = SystemTime::now();
    let day = Duration::from_secs(86400);
    set(now + day);
    moves(&file, false, "a read before the time");
    set(now - day * 2);
    let quiet = must(options.custom_flags(O_NOATIME).open(path), "open");
    moves(&quiet, false, "a read with O_NOATIME");
    moves(&file, true, "a read two days later");

    let mut flags = 0u32;
    let fd = file.as_raw_fd() as u64;
    let at = &raw mut flags as u64;
    must(call(Sys::ioctl, [fd, FS_IOC_GETFLAGS, at]), "get flags");
    let flags = flags | FS_NOATIME_FL;
    let at = &raw const flags as u64;
    must(call(Sys::ioctl, [fd, FS_IOC_SETFLAGS, at]), "set flags");
    moves(&file, false, "a read of a file with the noatime flag");
    must(fs::remove_file(path), "remove");

    by_mount("/access-times-of", "/access-times-of", "", MS_BIND);
    by_mount("/access-times-of", "tmpfs", "tmpfs", 0);
    inside(0, || {
        symlinks("/access-times-of-links");
        for kind in ["", "tmpfs"] {
            mounted(kind);
        }
        overlays();
    });
}

/// Overlays: the time is that of the upper file, which moves as the mount of
/// the overlay says, whatever that of the layer does. A lower file has none.
fn overlays() {
    for kind in ["", "tmpfs"] {
        let dir = "/access-times-of-layers";
        must(fs::create_dir(dir), "mkdir");
        let flags = if kind.is_empty() { MS_BIND } else { 0 };
        must(
            mount(if kind.is_empty() { dir } else { kind }, dir, kind, flags),
            "the layers",
        );
        must(
            mount("", dir, "", MS_REMOUNT | MS_BIND | MS_NOATIME),
            "a remount",
        );
        overlay(&Layers::new(dir), kind);
        must(cases::namespaces::umount(dir, 0), "umount");
        must(fs::remove_dir_all(dir), "remove");
    }
}

fn overlay(layers: &Layers, kind: &str) {
    for name in ["low", "copied", "bare"] {
        layers.put(&format!("low1/{name}"), "text");
    }
    must(fs::create_dir(layers.at("low1/below")), "mkdir");
    layers.mount(",metacopy=on");
    let at = |name: &str| layers.at(&format!("merged/{name}"));
    let open = |name: &str, flags| {
        let mut options = File::options();
        must(
            options.read(true).custom_flags(flags).open(at(name)),
            "open",
        )
    };
    let read = |file: &File| {
        must(file.read_at(&mut [0; 4], 0), "read");
    };
    let list = |name: &str| drop(names(&at(name)));
    let moves = |name: &str, want, what: &str, call: &dyn Fn()| {
        follows(
            &at(name),
            want,
            &format!("layers on {kind:?}: {what}"),
            call,
        );
    };

    must(fs::write(at("own"), "text"), "write");
    let (own, quiet) = (open("own", 0), open("own", O_NOATIME));
    moves("own", true, "the first read", &|| read(&own));
    moves("own", false, "another read", &|| read(&own));
    age(&at("own"), 2);
    moves("own", false, "a read with O_NOATIME", &|| read(&quiet));
    moves("own", true, "a read two days later", &|| read(&own));

    must(symlink("own", at("link")), "symlink");
    moves("link", true, "the first that follows a link", &|| {
        stat(&at("link"))
    });
    moves("link", false, "the next", &|| stat(&at("link")));

    must(fs::create_dir(at("dir")), "mkdir");
    moves("dir", true, "the first listing", &|| list("dir"));
    moves("dir", false, "another listing", &|| list("dir"));
    age(&at("dir"), 2);
    moves("dir", true, "a listing two days later", &|| list("dir"));

    let low = open("low", 0);
    for name in ["low", "below"] {
        moves(name, false, "a lower file", &|| match name {
            "low" => read(&low),
            _ => list(name),
        });
    }
    let below = layers.at("low1/low");
    follows(&below, false, "a lower file itself", || read(&low));

    // The first gets a copy with its data, the other one without.
    let copied = open("copied", 0);
    read(&copied);
    drop(must(
        File::options().append(true).open(at("copied")),
        "open",
    ));
    let bare = open("bare", 0);
    let mode = fs::Permissions::from_mode(0o600);
    must(fs::set_permissions(at("bare"), mode), "chmod");
    for (name, file) in [("copied", &copied), ("bare", &bare)] {
        moves(name, true, &format!("the first read of {name}"), &|| {
            read(file)
        });
        moves(name, false, &format!("another of {name}"), &|| read(file));
    }

    let merged = layers.at("merged");
    let flags = MS_REMOUNT | MS_BIND | MS_NOATIME;
    must(mount("", &merged, "", flags), "a remount");
    age(&at("own"), 2);
    age(&at("link"), 2);
    moves("own", false, "a read on noatime", &|| read(&open("own", 0)));
    moves("link", false, "a link on noatime", &|| stat(&at("link")));
    drop((own, quiet, copied, bare, low));
    layers.unmount();
}

/// Files, directories and symlinks below a mount of the disk, or of a new
/// filesystem of `kind`.
fn mounted(kind: &str) {
    let dir = "/access-times-of-a-mount";
    must(fs::create_dir(dir), "mkdir");
    let (from, flags) = match kind {
        "" => (dir, MS_BIND),
        _ => (kind, MS_RELATIME),
    };
    must(mount(from, dir, kind, flags), "a mount");
    symlinks(&format!("{dir}/links"));
    let (file, below) = (format!("{dir}/file"), format!("{dir}/below"));
    must(fs::write(&file, "text"), "write");
    must(fs::create_dir(&below), "mkdir");
    let read = || drop(must(fs::read(&file), "read"));
    let list = || assert_eq!(must(fs::read_dir(&below), "open").count(), 0);
    for (flags, reads, lists) in [
        (MS_NOATIME, false, false),
        (MS_RELATIME | MS_NODIRATIME, true, false),
        (MS_RELATIME, false, true),
    ] {
        must(
            mount("", dir, "", MS_REMOUNT | MS_BIND | flags),
            "a remount",
        );
        follows(
            &file,
            reads,
            &format!("a read, mount flags {flags:#x}"),
            read,
        );
        follows(
            &below,
            lists,
            &format!("a listing, mount flags {flags:#x}"),
            list,
        );
    }
    follows(&file, false, "another read", read);
    follows(&below, false, "another listing", list);
    let entry = format!("{below}/entry");
    must(File::create(&entry), "create");
    must(fs::remove_file(&entry), "remove");
    follows(&below, true, "a listing after a change", list);
    follows(&below, false, "the listing after it", list);
    age(&below, 2);
    follows(&below, true, "a listing two days later", list);
    must(fs::remove_dir(&below), "rmdir");
    must(fs::remove_file(&file), "remove");
    must(cases::namespaces::umount(dir, 0), "umount");
    must(fs::remove_dir(dir), "rmdir");
}

/// What the flags of a mount say of its files, for one of `source` at `dir`.
fn by_mount(dir: &str, source: &str, kind: &str, flags: u64) {
    must(fs::create_dir(dir), "mkdir");
    let place = text(dir);
    let mount = |source: &str, kind: &str, flags: u64| {
        let (source, kind) = (text(source), text(kind));
        let args = [at(&source), at(&place), at(&kind), flags, 0];
        must(call(Sys::mount, args), "mount");
    };
    mount(source, kind, flags);
    let path = format!("{dir}/file");
    must(fs::write(&path, b"some"), "write");
    // Whether each of three reads moves the time.
    let moves = || {
        [(); 3].map(|()| {
            let accessed = || must(must(fs::metadata(&path), "stat").accessed(), "atime");
            let before = accessed();
            sleep(Duration::from_millis(20));
            must(fs::read(&path), "read");
            accessed() > before
        })
    };
    for (rule, name, want) in [
        (MS_NOATIME, "noatime", [false; 3]),
        (MS_RELATIME, "relatime", [true, false, false]),
        (MS_STRICTATIME, "strictatime", [true; 3]),
        (MS_RELATIME, "relatime again", [false; 3]),
    ] {
        mount("none", "", MS_REMOUNT | MS_BIND | rule);
        expect(moves(), want, &format!("reads with {name} of {source}"));
    }
    must(call(Sys::umount2, [at(&place), 0]), "umount");
    must(fs::remove_dir_all(dir), "remove");
}

/// Symlinks, one with a target in its inode and one with a longer target.
fn symlinks(dir: &str) {
    must(fs::create_dir(dir), "mkdir");
    must(File::create(format!("{dir}/file")), "create");
    let long = format!("{}file", "./".repeat(100));
    for (name, target) in [("short", "file"), ("long", &*long)] {
        let link = format!("{dir}/{name}");
        must(symlink(target, &link), "symlink");
        links(dir, name);
        must(fs::remove_file(&link), "remove");
    }
    must(symlink(".", format!("{dir}/way")), "symlink");
    let way = format!("{dir}/way");
    let through = format!("{way}/file");
    follows(&way, true, "a walk through a link", || stat(&through));
    follows(&way, false, "another walk", || stat(&through));
    must(fs::remove_dir_all(dir), "remove");
}

fn links(dir: &str, name: &str) {
    let link = format!("{dir}/{name}");
    let read = || drop(must(fs::read_link(&link), "readlink"));
    let look = || {
        must(fs::symlink_metadata(&link), "lstat");
    };
    follows(&link, false, "lstat", look);
    follows(&link, true, "the first that follows it", || stat(&link));
    follows(&link, false, "the next that follows it", || stat(&link));
    follows(&link, false, "readlink after that", read);
    age(&link, 2);
    follows(&link, true, "readlink two days later", read);
    age(&link, 2);
    follows(&link, true, "one that follows it two days later", || {
        stat(&link)
    });

    must(mount(dir, dir, "", MS_BIND), "a bind mount");
    for (flags, want) in [
        (MS_NOATIME, false),
        (MS_RELATIME | MS_RDONLY, false),
        (MS_RELATIME | MS_NODIRATIME, true),
    ] {
        age(&link, 2);
        let flags = MS_REMOUNT | MS_BIND | flags;
        must(mount("", dir, "", flags), "a remount");
        follows(&link, want, &format!("mount flags {flags:#x}"), || {
            stat(&link)
        });
        must(
            mount("", dir, "", MS_REMOUNT | MS_BIND | MS_RELATIME),
            "a remount",
        );
    }
    must(cases::namespaces::umount(dir, 0), "umount");
}

fn stat(path: &str) {
    must(fs::metadata(path), "stat");
}

/// Checks whether `call` moves the access time of `link`.
fn follows(link: &str, want: bool, what: &str, call: impl Fn()) {
    let accessed = || {
        let meta = must(fs::symlink_metadata(link), "lstat");
        must(meta.accessed(), "atime")
    };
    let before = accessed();
    sleep(STEP);
    call();
    expect(accessed() > before, want, &format!("{link}: {what}"));
}

/// Has `link` last followed so many `days` ago.
fn age(link: &str, days: i64) {
    let now = must(
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH),
        "the time",
    );
    let times = [now.as_secs() as i64 - days * 86400, 0, 0, UTIME_OMIT];
    let link = text(link);
    let args = [CWD, at(&link), times.as_ptr() as u64, AT_SYMLINK_NOFOLLOW];
    must(call(Sys::utimensat, args), "utimensat");
}
