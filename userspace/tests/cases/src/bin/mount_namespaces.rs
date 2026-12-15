//! Mount namespaces: trees of their own, how changes pass between them,
//! `pivot_root`, and their files in `/proc`.

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

use cases::identity::{become_user, expect, isolated};
use cases::namespaces::*;
use cases::raw::{call, Sys, EBUSY, EINVAL, ENOENT, EPERM};
use cases::sys;

const HERE: &str = "/tmp/mount_namespaces";

fn path(name: &str) -> String {
    format!("{HERE}/{name}")
}

fn tmpfs(name: &str) {
    must(mount("tmpfs", &path(name), "tmpfs", 0), "a tmpfs");
}

fn made(name: &str) -> bool {
    mount_at(&path(name)).is_some()
}

fn share(flags: u64) {
    must(mount("", HERE, "", flags | MS_REC), "a change of sharing");
}

fn note(name: &str, text: &str) {
    must(fs::write(path(name), text), name);
}

fn read(name: &str) -> String {
    fs::read_to_string(path(name)).unwrap_or_else(|err| err.to_string())
}

/// A child in a mount namespace of its own that waits for the test to
/// change something, and tells whether it sees the mounts in `names` then.
struct Other {
    pid: sys::Pid,
    go: i32,
    tell: i32,
}

impl Other {
    fn new(setup: impl FnOnce(), names: &'static [&'static str]) -> Other {
        let ((go_read, go), (tell, tell_write)) = (sys::pipe_pair(), sys::pipe_pair());
        let pid = sys::spawn(|| {
            must(unshare(CLONE_NEWNS), "unshare");
            setup();
            let asked = || {
                let mut byte = 0u8;
                // SAFETY: `byte` has room for the one read.
                let count = unsafe { sys::read(go_read, (&raw mut byte).cast(), 1) };
                count == 1 && byte == b'?'
            };
            let _ = sys::write_all(tell_write, b"r");
            while asked() {
                let seen: Vec<u8> = names.iter().map(|name| b'0' + made(name) as u8).collect();
                let _ = sys::write_all(tell_write, &seen);
            }
            0
        });
        // SAFETY: the child has these ends.
        unsafe { (sys::close(go_read), sys::close(tell_write)) };
        let other = Other { pid, go, tell };
        other.read(1);
        other
    }

    fn read(&self, count: usize) -> String {
        let mut buf = vec![0u8; count];
        // SAFETY: `buf` has room for `count` bytes.
        unsafe { sys::read(self.tell, buf.as_mut_ptr().cast(), count) };
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn sees(&self, count: usize) -> String {
        must(sys::write_all(self.go, b"?"), "a word to the child");
        self.read(count)
    }

    fn end(self) {
        must(sys::write_all(self.go, b"."), "a word to the child");
        // SAFETY: the descriptors are this test's own.
        unsafe { (sys::close(self.go), sys::close(self.tell)) };
        expect(sys::wait(self.pid), 0, "the child's status");
    }
}

fn private() {
    let before = namespace("self", "mnt");
    tmpfs("a");
    note("a/file", "shown");
    share(MS_PRIVATE);
    isolated(|| {
        must(std::env::set_current_dir(path("a")), "chdir");
        must(unshare(CLONE_NEWNS), "unshare");
        expect(
            namespace("self", "mnt") == before,
            false,
            "another namespace",
        );
        expect(
            fs::read_to_string("file").ok(),
            Some("shown".into()),
            "a file",
        );
        tmpfs("b");
        note("b/file", "hidden");
        must(umount(&path("a"), MNT_DETACH), "umount");
        expect(
            read("a/file").contains("No such file"),
            true,
            "what was under it",
        );
        // The working directory went along, and is out of the tree.
        expect(fs::read_to_string("file").ok(), Some("shown".into()), "it");
    });
    expect(
        (made("a"), made("b")),
        (true, false),
        "the tree left behind",
    );
    must(umount(&path("a"), 0), "umount");
}

fn propagated() {
    share(MS_SHARED);
    let peer = Other::new(|| {}, &["a", "b"]);
    let slave = Other::new(|| share(MS_SLAVE), &["a", "b"]);
    let private = Other::new(|| share(MS_PRIVATE), &["a", "b"]);
    tmpfs("a");
    expect(peer.sees(2), "10".into(), "a peer");
    expect(slave.sees(2), "10".into(), "a slave");
    expect(private.sees(2), "00".into(), "a private one");
    let theirs = mounts_of(&slave.pid.to_string());
    let theirs = theirs.iter().find(|mount| mount.at == path("a"));
    let ours = must(mount_at(&path("a")).ok_or("none"), "the mount here");
    expect(
        theirs.map(|it| (it.shared, it.master)),
        Some((None, ours.shared)),
        "its master",
    );
    must(umount(&path("a"), 0), "umount");
    expect(peer.sees(2), "00".into(), "a peer after it");
    expect(slave.sees(2), "00".into(), "a slave after it");
    for other in [peer, slave, private] {
        other.end();
    }

    // A slave's own mounts stay with it.
    isolated(|| {
        must(unshare(CLONE_NEWNS), "unshare");
        share(MS_SLAVE);
        tmpfs("b");
    });
    expect(made("b"), false, "a slave's mount");
    isolated(|| {
        must(unshare(CLONE_NEWNS), "unshare");
        tmpfs("b");
    });
    expect(made("b"), true, "a peer's mount, which outlives it");
    must(umount(&path("b"), 0), "umount");
}

fn refused() {
    tmpfs("a");
    must(fs::create_dir(path("a/in")), "mkdir");
    let moved = mount(&path("a"), &path("b"), "", MS_MOVE);
    expect(moved, Err(EINVAL), "a move from a shared mount");
    share(MS_PRIVATE);
    must(mount("", &path("a"), "", MS_UNBINDABLE), "unbindable");
    expect(
        mount_at(&path("a")).map(|it| it.unbindable),
        Some(true),
        "its tag",
    );
    let bound = mount(&path("a"), &path("b"), "", MS_BIND);
    expect(bound, Err(EINVAL), "a bind of it");
    expect(
        mount("", &path("a/in"), "", MS_SHARED),
        Err(EINVAL),
        "no mount's root",
    );
    let two = mount("", &path("a"), "", MS_SHARED | MS_SLAVE);
    expect(two, Err(EINVAL), "two kinds at once");
    must(mount(&path("a"), &path("b"), "", MS_MOVE), "a move");
    expect((made("a"), made("b")), (false, true), "where it is");
    must(umount(&path("b"), 0), "umount");
    expect(umount(&path("b"), 0), Err(EINVAL), "no mount");
    expect(umount(&path("none"), 0), Err(ENOENT), "no file");
    isolated(|| {
        become_user(1000, 1000, &[]);
        expect(unshare(CLONE_NEWNS), Err(EPERM), "a user's unshare");
        expect(
            pivot_root("/tmp", "/tmp"),
            Err(EPERM),
            "a user's pivot_root",
        );
    });
    let both = call(Sys::clone, [CLONE_NEWNS | CLONE_FS, 0, 0, 0, 0]);
    expect(both, Err(EINVAL), "a tree for a shared root");
}

/// Makes a tree whose root is a mount on another, as after `switch_root`,
/// and takes another root for it.
fn pivoted() {
    inside(0, || {
        tmpfs("a");
        for name in ["a/proc", "a/new", "a/put"] {
            must(fs::create_dir(path(name)), "mkdir");
        }
        must(mount("/proc", &path("a/proc"), "", MS_BIND), "proc");
        note("a/old", "old");
        must(std::os::unix::fs::chroot(path("a")), "chroot");
        must(std::env::set_current_dir("/"), "chdir");
        expect(
            pivot_root("/new", "/new"),
            Err(EBUSY),
            "a place on the root",
        );
        must(mount("tmpfs", "/new", "tmpfs", 0), "a tmpfs");
        for name in ["/new/proc", "/new/put"] {
            must(fs::create_dir(name), "mkdir");
        }
        must(fs::write("/new/new", "new"), "a file");
        must(mount("/proc", "/new/proc", "", MS_BIND), "proc");
        expect(
            pivot_root("/new", "/put"),
            Err(EBUSY),
            "an old root not below",
        );
        must(mount("", "/", "", MS_SHARED), "a shared root");
        expect(
            pivot_root("/new", "/new/put"),
            Err(EINVAL),
            "a shared parent",
        );
        must(mount("", "/", "", MS_PRIVATE), "a private root");
        // Another process with the same root goes along.
        let (ready, go) = sys::pipe_pair();
        let child = sys::spawn(|| {
            // SAFETY: this end is the parent's.
            unsafe { sys::close(go) };
            let _ = sys::read_to_end(ready);
            (fs::read_to_string("/new").ok() != Some("new".into())) as i32
        });
        must(pivot_root("/new", "/new/put"), "pivot_root");
        // SAFETY: the test's own ends.
        unsafe { (sys::close(go), sys::close(ready)) };
        expect(sys::wait(child), 0, "the other process");
        expect(
            fs::read_to_string("/new").ok(),
            Some("new".into()),
            "the new root",
        );
        expect(
            fs::read_to_string("/put/old").ok(),
            Some("old".into()),
            "the old one",
        );
        must(umount("/put", MNT_DETACH), "umount of the old root");
        expect(fs::exists("/put/old").ok(), Some(false), "it after");
        let root = must(mount_at("/").ok_or("none"), "the root's line");
        expect(mounts_of("self").len(), 2, "the mounts left");
        expect(root.kind, "tmpfs".into(), "its kind");

        // The old root on top of the new one, where one name finds both.
        must(mount("tmpfs", "/put", "tmpfs", 0), "a tmpfs");
        must(fs::write("/put/last", "last"), "a file");
        must(std::env::set_current_dir("/put"), "chdir");
        must(pivot_root(".", "."), "pivot_root in place");
        must(umount(".", MNT_DETACH), "umount in place");
        expect(
            fs::read_to_string("/last").ok(),
            Some("last".into()),
            "the last root",
        );
        expect(fs::exists("/new").ok(), Some(false), "the one before");
    });
}

/// The root a system boots with sits on an empty directory, so it goes as
/// any other.
fn first_root_gone() {
    inside(0, || {
        expect(
            fs::read_dir("/").map(|it| it.count() > 0).ok(),
            Some(true),
            "/",
        );
        must(umount("/", MNT_DETACH), "umount of the root");
        expect(fs::exists("/proc/self").ok(), Some(false), "what was on it");
    });
}

fn entered() {
    let own = namespace("self", "mnt");
    let inode = must(fs::metadata("/proc/self/ns/mnt"), "stat").ino();
    expect(own.clone(), format!("mnt:[{inode}]"), "the name");
    let other = Other::new(
        || {
            share(MS_PRIVATE);
            tmpfs("b");
            note("b/file", "theirs");
        },
        &["b"],
    );
    let file = format!("/proc/{}/ns/mnt", other.pid);
    let pidfd = must(call(Sys::pidfd_open, [other.pid as u64, 0]), "pidfd_open");
    isolated(|| {
        expect(enter(&file, CLONE_NEWNET), Err(EINVAL), "another kind");
        expect(
            call(Sys::setns, [pidfd, 0]),
            Err(EINVAL),
            "no kind of a process",
        );
        must(enter(&file, CLONE_NEWNS), "setns");
        expect(read("b/file"), "theirs".into(), "a file there");
        expect(
            std::env::current_dir().ok(),
            Some("/".into()),
            "the place in it",
        );
        expect(namespace("self", "mnt") == own, false, "the namespace");
        become_user(1000, 1000, &[]);
        expect(enter("/proc/self/ns/mnt", 0), Err(EPERM), "a user's setns");
    });
    isolated(|| {
        must(
            call(Sys::setns, [pidfd, CLONE_NEWNS]),
            "setns through a pidfd",
        );
        expect(read("b/file"), "theirs".into(), "a file there");
    });
    let plain = must(fs::File::open("/proc/self/stat"), "open");
    let wrong = call(Sys::setns, [plain.as_raw_fd() as u64, 0]);
    expect(wrong, Err(EINVAL), "no namespace's file");

    // Its file keeps the namespace: open, and mounted somewhere.
    note("kept", "");
    must(
        mount(&file, &path("kept"), "", MS_BIND),
        "a bind of its file",
    );
    let line = must(mount_at(&path("kept")).ok_or("none"), "its line");
    expect(line.kind, "nsfs".into(), "its kind");
    expect(
        line.part,
        namespace(&other.pid.to_string(), "mnt"),
        "what it shows",
    );
    let own_file = mount("/proc/self/ns/mnt", &path("none"), "", MS_BIND);
    expect(own_file, Err(ENOENT), "a place that is not there");
    note("none", "");
    let own_file = mount("/proc/self/ns/mnt", &path("none"), "", MS_BIND);
    expect(own_file, Err(EINVAL), "a namespace that would keep itself");
    other.end();
    isolated(|| {
        must(enter(&path("kept"), 0), "setns through a mount");
        expect(read("b/file"), "theirs".into(), "a file of nobody else's");
    });
    must(umount(&path("kept"), 0), "umount");
}

fn main() {
    must(fs::create_dir_all(HERE), "mkdir");
    must(mount("tmpfs", HERE, "tmpfs", 0), "a place for the test");
    share(MS_PRIVATE);
    for name in ["a", "b"] {
        must(fs::create_dir(path(name)), "mkdir");
    }
    private();
    propagated();
    refused();
    pivoted();
    first_root_gone();
    entered();
    must(umount(HERE, MNT_DETACH), "umount");
    let _ = fs::remove_dir(HERE);
}
