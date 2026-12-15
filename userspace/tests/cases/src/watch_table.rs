//! What each operation on files makes the inotify watches on them hear.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::process::Command;

use super::fail;
use super::identity::{expect, must};
use super::raw::{at, call, text, Sys, CWD};
use super::watches::{shown, Inotify, IN_ALL_EVENTS};

extern "C" {
    fn sendfile(output: i32, input: i32, offset: *mut i64, count: usize) -> isize;
}

const UTIME_OMIT: i64 = (1 << 30) - 2;

/// One operation in a directory with the files `f` and `g` and the
/// directory `sub`, all four watched for everything.
struct Case {
    what: &'static str,
    /// What comes before the watches.
    before: fn(&Place),
    act: fn(&Place),
    /// What the watches hear, as [`shown`] writes it: the directory's is
    /// called `dir`.
    want: &'static [&'static str],
}

struct Place(String);

impl Place {
    fn at(&self, name: &str) -> String {
        format!("{}/{name}", self.0)
    }

    fn read(&self, name: &str) -> File {
        File::open(self.at(name)).unwrap_or_else(|err| fail(format!("open {name}: {err}")))
    }

    fn write(&self, name: &str) -> File {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.at(name));
        file.unwrap_or_else(|err| fail(format!("open {name} to write: {err}")))
    }

    fn rename(&self, from: &str, to: &str) {
        fs::rename(self.at(from), self.at(to)).unwrap();
    }

    fn set_times(&self, name: &str, atime: i64, mtime: i64) {
        let path = text(&self.at(name));
        let times = [1, atime, 1, mtime];
        let args = [CWD, at(&path), times.as_ptr() as u64, 0];
        must(call(Sys::utimensat, args), "utimensat");
    }
}

fn nothing(_: &Place) {}

fn permit(path: &str, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

const CASES: &[Case] = &[
    Case {
        what: "read",
        before: nothing,
        act: |d| expect(d.read("f").read(&mut [0; 2]).unwrap(), 2, "a read"),
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: ACCESS f",
            "f: ACCESS",
            "dir: CLOSE_NOWRITE f",
            "f: CLOSE_NOWRITE",
        ],
    },
    Case {
        what: "read at the end and write nothing",
        before: nothing,
        act: |d| {
            let mut file = d.write("f");
            file.seek(SeekFrom::End(0)).unwrap();
            expect(file.read(&mut [0; 4]).unwrap(), 0, "a read at the end");
            expect(file.write(b"").unwrap(), 0, "a write of nothing");
        },
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: CLOSE_WRITE f",
            "f: CLOSE_WRITE",
        ],
    },
    Case {
        what: "write twice",
        before: nothing,
        act: |d| {
            let mut file = d.write("f");
            file.write_all(b"x").unwrap();
            file.write_all(b"y").unwrap();
        },
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: MODIFY f",
            "f: MODIFY",
            "dir: MODIFY f",
            "f: MODIFY",
            "dir: CLOSE_WRITE f",
            "f: CLOSE_WRITE",
        ],
    },
    Case {
        what: "write 3 MiB at once",
        before: nothing,
        act: |d| {
            let data = vec![7; 3 << 20];
            expect(d.write("f").write(&data).unwrap(), data.len(), "a write");
        },
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: MODIFY f",
            "f: MODIFY",
            "dir: CLOSE_WRITE f",
            "f: CLOSE_WRITE",
        ],
    },
    Case {
        what: "open to truncate",
        before: nothing,
        act: |d| drop(File::create(d.at("f")).unwrap()),
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: MODIFY f",
            "f: MODIFY",
            "dir: CLOSE_WRITE f",
            "f: CLOSE_WRITE",
        ],
    },
    Case {
        what: "create",
        before: nothing,
        act: |d| fs::write(d.at("new"), b"x").unwrap(),
        want: &[
            "dir: CREATE new",
            "dir: OPEN new",
            "dir: MODIFY new",
            "dir: CLOSE_WRITE new",
        ],
    },
    Case {
        what: "make a directory",
        before: nothing,
        act: |d| fs::create_dir(d.at("new")).unwrap(),
        want: &["dir: CREATE ISDIR new"],
    },
    Case {
        what: "make a symlink and read it",
        before: nothing,
        act: |d| {
            symlink("f", d.at("new")).unwrap();
            fs::read_link(d.at("new")).unwrap();
        },
        want: &["dir: CREATE new"],
    },
    Case {
        what: "open through a symlink",
        before: |d| symlink("f", d.at("link")).unwrap(),
        act: |d| drop(d.read("link")),
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: CLOSE_NOWRITE f",
            "f: CLOSE_NOWRITE",
        ],
    },
    Case {
        what: "bind a socket",
        before: nothing,
        act: |d| drop(UnixListener::bind(d.at("socket")).unwrap()),
        want: &["dir: CREATE socket"],
    },
    Case {
        what: "link",
        before: nothing,
        act: |d| fs::hard_link(d.at("f"), d.at("new")).unwrap(),
        want: &["f: ATTRIB", "dir: CREATE new"],
    },
    Case {
        what: "unlink",
        before: nothing,
        act: |d| fs::remove_file(d.at("f")).unwrap(),
        want: &["f: ATTRIB", "f: DELETE_SELF", "f: IGNORED", "dir: DELETE f"],
    },
    Case {
        what: "unlink one name of two",
        before: |d| fs::hard_link(d.at("f"), d.at("other")).unwrap(),
        act: |d| fs::remove_file(d.at("f")).unwrap(),
        want: &["f: ATTRIB", "dir: DELETE f"],
    },
    Case {
        what: "unlink an open file",
        before: nothing,
        act: |d| {
            let mut file = d.read("f");
            fs::remove_file(d.at("f")).unwrap();
            expect(file.read(&mut [0; 2]).unwrap(), 2, "a read");
        },
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "f: ATTRIB",
            "dir: DELETE f",
            "dir: ACCESS f",
            "f: ACCESS",
            "dir: CLOSE_NOWRITE f",
            "f: CLOSE_NOWRITE",
            "f: DELETE_SELF",
            "f: IGNORED",
        ],
    },
    Case {
        what: "remove a directory",
        before: nothing,
        act: |d| fs::remove_dir(d.at("sub")).unwrap(),
        want: &["sub: DELETE_SELF", "sub: IGNORED", "dir: DELETE ISDIR sub"],
    },
    Case {
        what: "fail to remove, open and make",
        before: nothing,
        act: |d| {
            fs::remove_file(d.at("sub")).unwrap_err();
            File::open(d.at("none")).unwrap_err();
            fs::create_dir(d.at("f")).unwrap_err();
        },
        want: &[],
    },
    Case {
        what: "rename",
        before: nothing,
        act: |d| d.rename("f", "new"),
        want: &[
            "dir: MOVED_FROM f #1",
            "dir: MOVED_TO new #1",
            "f: MOVE_SELF",
        ],
    },
    Case {
        what: "rename and use by the new name",
        before: nothing,
        act: |d| {
            d.rename("f", "new");
            drop(d.read("new"));
        },
        want: &[
            "dir: MOVED_FROM f #1",
            "dir: MOVED_TO new #1",
            "f: MOVE_SELF",
            "dir: OPEN new",
            "f: OPEN",
            "dir: CLOSE_NOWRITE new",
            "f: CLOSE_NOWRITE",
        ],
    },
    Case {
        what: "rename over a file",
        before: nothing,
        act: |d| d.rename("f", "g"),
        want: &[
            "dir: MOVED_FROM f #1",
            "dir: MOVED_TO g #1",
            "g: ATTRIB",
            "f: MOVE_SELF",
            "g: DELETE_SELF",
            "g: IGNORED",
        ],
    },
    Case {
        what: "rename into another directory",
        before: nothing,
        act: |d| d.rename("f", "sub/new"),
        want: &[
            "dir: MOVED_FROM f #1",
            "sub: MOVED_TO new #1",
            "f: MOVE_SELF",
        ],
    },
    Case {
        what: "rename a directory",
        before: nothing,
        act: |d| d.rename("sub", "new"),
        want: &[
            "dir: MOVED_FROM ISDIR sub #1",
            "dir: MOVED_TO ISDIR new #1",
            "sub: MOVE_SELF",
        ],
    },
    Case {
        what: "rename to another name of the file",
        before: |d| fs::hard_link(d.at("f"), d.at("other")).unwrap(),
        act: |d| d.rename("f", "other"),
        want: &[],
    },
    Case {
        what: "rename twice",
        before: nothing,
        act: |d| {
            d.rename("f", "a");
            d.rename("g", "b");
        },
        want: &[
            "dir: MOVED_FROM f #1",
            "dir: MOVED_TO a #1",
            "f: MOVE_SELF",
            "dir: MOVED_FROM g #2",
            "dir: MOVED_TO b #2",
            "g: MOVE_SELF",
        ],
    },
    Case {
        what: "exchange",
        before: nothing,
        act: |d| {
            const RENAME_EXCHANGE: u64 = 2;
            let (f, sub) = (text(&d.at("f")), text(&d.at("sub")));
            let args = [CWD, at(&f), CWD, at(&sub), RENAME_EXCHANGE];
            must(call(Sys::renameat2, args), "renameat2");
        },
        want: &[
            "dir: MOVED_FROM f #1",
            "dir: MOVED_TO sub #1",
            "f: MOVE_SELF",
            "dir: MOVED_FROM ISDIR sub #2",
            "dir: MOVED_TO ISDIR f #2",
            "sub: MOVE_SELF",
        ],
    },
    Case {
        what: "chmod",
        before: nothing,
        act: |d| {
            permit(&d.at("f"), 0o600);
            permit(&d.at("sub"), 0o700);
            permit(&d.0, 0o700);
        },
        want: &[
            "dir: ATTRIB f",
            "f: ATTRIB",
            "dir: ATTRIB ISDIR sub",
            "sub: ATTRIB ISDIR",
            "dir: ATTRIB ISDIR",
        ],
    },
    Case {
        what: "fchmod, chown, and chown to nobody",
        before: nothing,
        act: |d| {
            let mode = fs::Permissions::from_mode(0o4755);
            File::open(d.at("f"))
                .unwrap()
                .set_permissions(mode)
                .unwrap();
            chown(d.at("f"), Some(1), Some(1)).unwrap();
            chown(d.at("f"), None, None).unwrap();
        },
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: ATTRIB f",
            "f: ATTRIB",
            "dir: CLOSE_NOWRITE f",
            "f: CLOSE_NOWRITE",
            "dir: ATTRIB f",
            "f: ATTRIB",
        ],
    },
    Case {
        what: "set both times, the access time, the other, and none",
        before: nothing,
        act: |d| {
            d.set_times("f", 0, 0);
            d.set_times("f", 0, UTIME_OMIT);
            d.set_times("f", UTIME_OMIT, 0);
            d.set_times("f", UTIME_OMIT, UTIME_OMIT);
        },
        want: &[
            "dir: ATTRIB f",
            "f: ATTRIB",
            "dir: ACCESS f",
            "f: ACCESS",
            "dir: MODIFY f",
            "f: MODIFY",
        ],
    },
    Case {
        what: "truncate by name",
        before: nothing,
        act: |d| {
            let path = text(&d.at("f"));
            must(call(Sys::truncate, [at(&path), 1]), "truncate");
        },
        want: &["dir: MODIFY f", "f: MODIFY"],
    },
    Case {
        what: "truncate by descriptor",
        before: nothing,
        act: |d| d.write("f").set_len(2).unwrap(),
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: MODIFY f",
            "f: MODIFY",
            "dir: CLOSE_WRITE f",
            "f: CLOSE_WRITE",
        ],
    },
    Case {
        what: "set and remove an attribute",
        before: nothing,
        act: |d| {
            let (path, name, value) = (text(&d.at("f")), text("user.note"), text("x"));
            let args = [at(&path), at(&name), at(&value), 1, 0];
            must(call(Sys::setxattr, args), "setxattr");
            must(
                call(Sys::removexattr, [at(&path), at(&name)]),
                "removexattr",
            );
        },
        want: &["dir: ATTRIB f", "f: ATTRIB", "dir: ATTRIB f", "f: ATTRIB"],
    },
    Case {
        what: "list a directory",
        before: nothing,
        act: |d| expect(fs::read_dir(d.at("sub")).unwrap().count(), 0, "entries"),
        want: &[
            "dir: OPEN ISDIR sub",
            "sub: OPEN ISDIR",
            "dir: ACCESS ISDIR sub",
            "sub: ACCESS ISDIR",
            "dir: ACCESS ISDIR sub",
            "sub: ACCESS ISDIR",
            "dir: CLOSE_NOWRITE ISDIR sub",
            "sub: CLOSE_NOWRITE ISDIR",
        ],
    },
    Case {
        what: "sendfile",
        before: |d| fs::write(d.at("f"), vec![7; 40 << 10]).unwrap(),
        act: |d| {
            let (from, to) = (d.read("f"), d.write("g"));
            let offset = std::ptr::null_mut();
            // SAFETY: both descriptors are open and there is no offset.
            let sent = unsafe { sendfile(to.as_raw_fd(), from.as_raw_fd(), offset, 40 << 10) };
            expect(sent, 40 << 10, "sendfile");
        },
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: OPEN g",
            "g: OPEN",
            "dir: ACCESS f",
            "f: ACCESS",
            "dir: MODIFY g",
            "g: MODIFY",
            "dir: CLOSE_WRITE g",
            "g: CLOSE_WRITE",
            "dir: CLOSE_NOWRITE f",
            "f: CLOSE_NOWRITE",
        ],
    },
    Case {
        what: "store through a mapping that outlives the descriptor",
        before: nothing,
        act: |d| {
            let file = d.write("f");
            let args = [0, 4096, 3, 1, file.as_raw_fd() as u64, 0];
            let map = must(call(Sys::mmap, args), "mmap");
            drop(file);
            // SAFETY: the mapping is this function's own, and the file has
            // bytes on its page.
            unsafe { *(map as *mut u8) = b'z' };
            permit(&d.at("g"), 0o600);
            must(call(Sys::munmap, [map, 4096]), "munmap");
        },
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: ATTRIB g",
            "g: ATTRIB",
            "dir: CLOSE_WRITE f",
            "f: CLOSE_WRITE",
        ],
    },
    Case {
        what: "open only the path",
        before: nothing,
        act: |d| {
            const O_PATH: u64 = 0o10000000;
            let path = text(&d.at("f"));
            let fd = must(call(Sys::openat, [CWD, at(&path), O_PATH]), "O_PATH");
            super::supervise::close(fd as i32);
        },
        want: &[],
    },
    Case {
        what: "close one descriptor of two",
        before: nothing,
        act: |d| {
            let file = d.read("f");
            let other = file.try_clone().unwrap();
            drop(file);
            permit(&d.at("g"), 0o600);
            drop(other);
        },
        want: &[
            "dir: OPEN f",
            "f: OPEN",
            "dir: ATTRIB g",
            "g: ATTRIB",
            "dir: CLOSE_NOWRITE f",
            "f: CLOSE_NOWRITE",
        ],
    },
];

/// Runs a copy of busybox under `name`: its own case, for what the kernel
/// reads of a program depends on it.
fn run_program(place: &Place, notify: &Inotify) {
    let program = place.at("true");
    fs::copy("/bin/busybox", &program).unwrap();
    let dir = notify.add(&place.0, IN_ALL_EVENTS);
    let status = Command::new(&program).status().unwrap();
    expect(status.success(), true, "true");
    expect(
        shown(&notify.events(), &[(dir, "dir")]),
        "dir: OPEN true\ndir: ACCESS true\ndir: CLOSE_NOWRITE true".into(),
        "what running a program tells",
    );
}

/// Checks every case in a directory made in `base`.
pub fn check(base: &str) {
    let root = format!("{base}/watched");
    let fresh = || {
        let _ = fs::remove_dir_all(&root);
        let place = Place(root.clone());
        fs::create_dir(&root).unwrap();
        fs::create_dir(place.at("sub")).unwrap();
        fs::write(place.at("f"), b"hello").unwrap();
        fs::write(place.at("g"), b"other").unwrap();
        place
    };
    let mut wrong = Vec::new();
    for case in CASES {
        let place = fresh();
        (case.before)(&place);
        let notify = Inotify::open();
        let mut watches: Vec<_> = ["f", "g", "sub"]
            .map(|name| (notify.add(&place.at(name), IN_ALL_EVENTS), name))
            .into();
        watches.push((notify.add(&place.0, IN_ALL_EVENTS), "dir"));
        (case.act)(&place);
        let got = shown(&notify.events(), &watches);
        if got != case.want.join("\n") {
            wrong.push(format!("{} in {base} told:\n{got}", case.what));
        }
    }
    if !wrong.is_empty() {
        fail(wrong.join("\n\n"));
    }
    run_program(&fresh(), &Inotify::open());
    fs::remove_dir_all(&root).unwrap();
}
