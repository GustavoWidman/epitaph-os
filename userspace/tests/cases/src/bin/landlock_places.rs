//! Landlock: which rights a file has when it is reached by something other
//! than a path from the root: a descriptor of what was removed or moved, a
//! mount of a directory, a copy of a mount.

use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};

use cases::identity::{expect, must};
use cases::landlock::{
    errno, limited, open_path, path, read, rename, sys_close, tree, Rules, BIND_TCP, EVERY,
    READ_FILE, REFER, SIGNAL,
};
use cases::namespaces::{mount, umount};
use cases::pty;
use cases::raw::{at, call, text, Sys, CWD, EACCES, EPERM, EXDEV};

const O_RDWR: u64 = 2;
const CLONE_NEWNS: u64 = 0x2_0000;
const MS_BIND: u64 = 1 << 12;
const MS_REC: u64 = 1 << 14;
const MS_PRIVATE: u64 = 1 << 18;
const MNT_DETACH: u64 = 2;
const OPEN_TREE_CLONE: u64 = 1;
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 4;

/// Runs `test` with mounts of its own.
fn apart(what: &str, test: impl FnOnce()) {
    limited(what, || {
        must(call(Sys::unshare, [CLONE_NEWNS]), "unshare");
        must(mount("", "/", "", MS_PRIVATE | MS_REC), "private mounts");
        test();
    });
}

fn bind(from: &str, to: &str) {
    must(mount(&path(from), &path(to), "", MS_BIND), "bind");
}

/// Reads `file` of the directory `dir`.
fn inside(dir: u64, file: &str) -> Result<(), i32> {
    call(Sys::openat, [dir, at(&text(file)), 0]).map(sys_close)
}

/// What was removed has the rights of the place it was in.
fn removed() {
    Rules::files(EVERY).beneath("open", EVERY).enforce();
    let file = must(pty::open(&path("open/file"), O_RDWR), "a file");
    let dir = must(pty::open(&path("open/dir"), 0), "a directory");
    must(errno(fs::remove_file(path("open/file"))), "remove the file");
    must(
        errno(fs::remove_dir(path("open/dir"))),
        "remove the directory",
    );
    let again = |fd, flags| pty::open(&format!("/proc/self/fd/{fd}"), flags).map(pty::close);
    expect(again(file, O_RDWR), Ok(()), "open the removed file again");
    expect(again(dir, 0), Ok(()), "open the removed directory again");
}

/// `real/sub` is bound to `view`, and `in` leaves it while it is open.
fn disconnected() {
    bind("real/sub", "view");
    let cases = [
        ("real", Err(EACCES)),
        ("other", Ok(())),
        ("view", Ok(())),
        ("real/sub/in", Ok(())),
    ];
    for (rule, want) in cases {
        limited(rule, || {
            let rules = Rules::files(READ_FILE).beneath(rule, READ_FILE);
            let dir = open_path(&path("view/in"));
            must(rename("real/sub/in", "other/in"), "move it away");
            rules.enforce();
            expect(inside(dir.as_raw_fd() as u64, "file"), want, rule);
        });
        must(rename("other/in", "real/sub/in"), "move it back");
    }
    limited("a mount that is gone", || {
        let dir: OwnedFd = open_path(&path("view"));
        let rules = Rules::files(READ_FILE).beneath("real", READ_FILE);
        must(umount(&path("view"), MNT_DETACH), "unmount");
        rules.enforce();
        let got = inside(dir.as_raw_fd() as u64, "stay");
        expect(got, Err(EACCES), "a file above whose mount the rule is");
    });
}

/// The copy of a mount ends at its root, so rules above do not reach it.
fn copied() {
    Rules::files(READ_FILE).beneath("real", READ_FILE).enforce();
    let copy = |name: &str| {
        let name = text(&path(name));
        let args = [CWD, at(&name), OPEN_TREE_CLONE];
        must(call(Sys::open_tree, args), "open_tree")
    };
    let (whole, part) = (copy("real"), copy("real/sub"));
    expect(inside(whole, "sub/stay"), Ok(()), "a copy with the rule");
    expect(inside(part, "stay"), Err(EACCES), "a copy below the rule");
    let (none, to) = (text(""), text(&path("view")));
    let args = [whole, at(&none), CWD, at(&to), MOVE_MOUNT_F_EMPTY_PATH];
    let moved = call(Sys::move_mount, args);
    expect(moved, Err(EPERM), "attach the copy");
}

/// Two names of a directory have the rights of their own places.
fn referred() {
    bind("real/sub", "view");
    Rules::files(EVERY).beneath("view", EVERY).enforce();
    let within = rename("view/in/file", "view/file");
    expect(within, Ok(()), "a move below the rule");
    let across = rename("view/file", "real/sub/in/file");
    expect(across, Err(EXDEV), "a move between two mounts");
}

/// A domain that says nothing of files leaves moves between directories to
/// the others.
fn layers() {
    let files = || Rules::files(REFER).beneath("", REFER);
    let others = [(BIND_TCP, 0), (0, SIGNAL)];
    for (net, scoped) in others {
        for first in [true, false] {
            limited("two domains", || {
                let other = Rules::new(0, net, scoped);
                if first {
                    other.enforce();
                }
                files().enforce();
                if !first {
                    other.enforce();
                }
                expect(rename("real/file", "other/file"), Ok(()), "a move");
                expect(rename("other/file", "real/file"), Ok(()), "and back");
                // One that limits files forbids them unless it allows them.
                Rules::files(READ_FILE).beneath("", READ_FILE).enforce();
                let moved = rename("real/file", "other/file");
                expect(moved, Err(EXDEV), "a move in all domains");
            });
        }
    }
    expect(read("real/file"), Ok(9), "the file where it was");
}

fn main() {
    tree(&["open/file", "open/dir/"]);
    limited("what was removed", removed);
    let files = [
        "real/file",
        "real/sub/stay",
        "real/sub/in/file",
        "view/",
        "other/",
    ];
    tree(&files);
    layers();
    apart("what was moved", disconnected);
    tree(&files);
    apart("the copy of a mount", copied);
    apart("a directory mounted twice", referred);
}
