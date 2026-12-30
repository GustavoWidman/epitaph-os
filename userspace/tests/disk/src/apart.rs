//! Trees of mounts that are in no namespace and go with an open file, as
//! `open_tree` with `OPEN_TREE_CLONE` and `fsmount` make them. Under each kernel
//! `move_mount` puts some somewhere that the last one had, and they have to be
//! what they would have been without a start.

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use cases::identity::{expect, must};
use cases::idmapped_mounts::{owned, owners};
use cases::mount_fds::{attach, command, fsmount, fsopen, set, CREATE};
use cases::namespaces::{unshare, CLONE_NEWNS, MS_PRIVATE, MS_REC};
use cases::raw::{at, call, text, Sys, CWD};
use cases::sys;
use cases::unix::{pair, receive_files, send_files};

use crate::stay::{make, mount, names, unmount, Child, BIND, DETACH, SHARED, SLAVE};

/// Where a tree comes when it is put somewhere.
const PLACE: &str = "/apart/place";
/// The same in the namespace of those who never rest.
const THEIRS: &str = "/apart/theirs";
/// A shared mount with another one below, which the trees show.
const FROM: &str = "/apart/from";
/// A slave of that.
const HEARS: &str = "/apart/hears";
/// What the trees have files of.
const BELOW: &str = "below";
const MOUNT_ATTR_NOSUID: u64 = 2;

pub struct ApartTrees {
    /// Each of them stays where it is until the end.
    kept: [(&'static str, OwnedFd); 3],
    /// These go somewhere under the next kernel.
    copy: OwnedFd,
    slave: OwnedFd,
    /// Has one on its way.
    way: [OwnedFd; 2],
    busy: Child,
}

/// A copy of the mount at `from`, or of all below it as well.
pub fn copy(from: &str, is_whole: bool) -> OwnedFd {
    const OPEN_TREE_CLONE: u64 = 1;
    const AT_RECURSIVE: u64 = 0x8000;
    let flags = OPEN_TREE_CLONE | if is_whole { AT_RECURSIVE } else { 0 };
    let tree = call(Sys::open_tree, [CWD, at(&text(from)), flags]);
    own(must(tree, "open_tree"))
}

fn own(file: u64) -> OwnedFd {
    // SAFETY: it is new, and nobody else has it.
    unsafe { OwnedFd::from_raw_fd(file as i32) }
}

fn number(file: &OwnedFd) -> u64 {
    file.as_raw_fd() as u64
}

/// A filesystem of this `kind` that is mounted nowhere.
pub fn made(kind: &str, options: &[(&str, &str)]) -> OwnedFd {
    let context = own(must(fsopen(kind), "fsopen"));
    for (key, value) in options {
        must(set(number(&context), key, Some(value)), key);
    }
    must(command(number(&context), CREATE), kind);
    let made = fsmount(number(&context), MOUNT_ATTR_NOSUID);
    own(must(made, "fsmount"))
}

/// The path of the file `name` in the directory that is open as `file`.
pub fn within(file: &OwnedFd, name: &str) -> String {
    format!("/proc/self/fd/{}/{name}", file.as_raw_fd())
}

/// The number of the mount that shows the file at `path`.
fn mount_of(path: &str) -> String {
    let file = must(File::open(path), path);
    let info = format!("/proc/self/fdinfo/{}", file.as_raw_fd());
    let info = must(fs::read_to_string(&info), &info);
    let mount = info.lines().find(|line| line.starts_with("mnt_id:"));
    mount.expect("each file is in a mount").to_owned()
}

/// All that is seen of the directory that is open as `file`.
fn seen(file: &OwnedFd) -> String {
    let link = format!("/proc/self/fd/{}", file.as_raw_fd());
    let link = must(fs::read_link(&link), &link);
    let of = |name: &str| {
        let path = within(file, name);
        let found = must(fs::metadata(&path), &path);
        let mode = found.mode();
        let owner = (found.uid(), found.gid());
        let (device, inode) = (found.dev(), found.ino());
        let mount = mount_of(&path);
        format!("{name:?} {device:x} {inode} {mode:o} {owner:?} {mount}")
    };
    let all = names(&within(file, ""));
    let all = all.iter().map(|name| of(&name.to_string_lossy()));
    let all: Vec<String> = [of("")].into_iter().chain(all).collect();
    format!("{link:?}\n{}", all.join("\n"))
}

impl ApartTrees {
    /// `mapped` is a directory whose files get other owners in one of the trees.
    pub fn make(mapped: &str) -> Self {
        for directory in [PLACE, THEIRS, FROM, HEARS] {
            make(directory);
        }
        mount("from", FROM, "tmpfs", 0, "size=1m");
        mount("none", FROM, "", SHARED, "");
        make(&format!("{FROM}/{BELOW}"));
        mount(BELOW, &format!("{FROM}/{BELOW}"), "tmpfs", 0, "size=1m");
        make(&format!("{FROM}/{BELOW}/directory"));
        must(fs::write(format!("{FROM}/file"), "from"), FROM);
        mount(FROM, HEARS, "", BIND, "");
        mount("none", HEARS, "", SLAVE, "");
        const SOCK_DGRAM: i32 = 2;
        let made = made("tmpfs", &[("size", "1m")]);
        must(fs::write(within(&made, "file"), "made"), "a file of it");
        let own = Self {
            kept: [
                ("a filesystem", made),
                ("a file", copy(&format!("{FROM}/file"), false)),
                ("one with other owners", own(owned(mapped, &owners()))),
            ],
            copy: copy(FROM, true),
            slave: copy(HEARS, false),
            way: pair(SOCK_DGRAM),
            busy: Child::new("whose threads have trees for a moment", never_rests),
        };
        own.send();
        own
    }

    fn send(&self) {
        send_files(&self.way[0], b"x", &[&copy(FROM, true)]);
    }

    /// What there is to see of them, which stays the same.
    pub fn describe(&self) -> Vec<(String, String)> {
        let [made, file, owned] = &self.kept;
        let directories = [made, owned].map(|(name, tree)| (*name, tree));
        let others = [("a copy", &self.copy), ("a slave", &self.slave)];
        let all = directories.into_iter().chain(others);
        let mut all: Vec<(String, String)> =
            all.map(|(name, tree)| (name.into(), seen(tree))).collect();
        let (name, file) = file;
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let text = must(fs::read_to_string(&path), name);
        let link = must(fs::read_link(&path), name);
        all.push((
            (*name).into(),
            format!("{link:?} {text} {}", mount_of(&path)),
        ));
        all
    }

    /// Puts those of the last kernel at a place, one after the other, and has
    /// others for the next one.
    pub fn use_them(&mut self, number: u32) {
        self.busy.look();
        let (_, _, mut on_its_way) = receive_files(&self.way[1], &mut [0], 24, 0);
        let on_its_way = on_its_way.pop().expect("one tree is on its way");
        let copy = std::mem::replace(&mut self.copy, self::copy(FROM, true));
        let slave = std::mem::replace(&mut self.slave, self::copy(HEARS, false));
        self.send();
        for (name, tree, tells) in [
            ("the copy", copy, true),
            ("the one on its way", on_its_way, true),
            ("the slave", slave, false),
        ] {
            put_somewhere(&format!("{name} under kernel {number}"), tree, tells);
        }
    }

    pub fn end(self) {
        let Self { kept, busy, .. } = self;
        busy.look();
        // Its children have the files that it got from here, which keep the
        // mounts in use.
        busy.end_with_group();
        let [made, file, owned] = kept.map(|(_, tree)| tree);
        must(attach(number(&made), PLACE), "move_mount");
        let read = fs::read_to_string(format!("{PLACE}/file"));
        expect(must(read, PLACE), "made".to_owned(), "its file");
        let mounts = must(fs::read_to_string("/proc/self/mountinfo"), "mountinfo");
        let line = mounts.lines().find(|line| line.contains(PLACE));
        let is_nosuid = line.is_some_and(|line| line.contains("nosuid"));
        expect(is_nosuid, true, &format!("its flags in {line:?}"));
        // Whoever closes it takes nothing away any more.
        drop(made);
        must(fs::metadata(format!("{PLACE}/file")), "its file");
        must(unmount(PLACE, 0), "unmounting the filesystem");
        must(attach(number(&owned), PLACE), "move_mount");
        let owner = must(fs::metadata(format!("{PLACE}/file")), PLACE).uid();
        expect(owner >= 10_000, true, "another owner");
        drop(owned);
        must(unmount(PLACE, 0), "unmounting the one with other owners");
        let place = format!("{FROM}/place");
        must(fs::write(&place, ""), &place);
        must(attach(number(&file), &place), "move_mount");
        let read = must(fs::read_to_string(&place), &place);
        expect(read, "from".to_owned(), "a file that is mounted");
        drop(file);
        for path in [&place[..], HEARS, FROM] {
            must(unmount(path, DETACH), path);
        }
    }
}

/// The `tree` at a place hears from the others what is mounted there, and
/// `tells` them of what is mounted in it or does not.
fn put_somewhere(name: &str, tree: OwnedFd, tells: bool) {
    let is_mount = |path: &str| {
        let above = Path::new(path).parent().expect("it is in a directory");
        mount_of(path) != mount_of(&above.to_string_lossy())
    };
    let new = |at: &str| format!("{at}/new");
    make(&new(FROM));
    mount("before", &new(FROM), "tmpfs", 0, "");
    expect(
        mount_of(&within(&tree, "new")),
        mount_of(&within(&tree, "")),
        &format!("{name} hears of nothing while it is nowhere"),
    );
    must(unmount(&new(FROM), 0), FROM);

    must(attach(number(&tree), PLACE), "move_mount");
    drop(tree);
    expect(
        must(fs::read_to_string(format!("{PLACE}/file")), PLACE),
        "from".to_owned(),
        &format!("a file of {name}"),
    );
    mount("after", &new(FROM), "tmpfs", 0, "");
    expect(
        [FROM, HEARS, PLACE].map(|at| is_mount(&new(at))),
        [true; 3],
        &format!("{name} hears of others"),
    );
    must(unmount(&new(FROM), 0), FROM);
    mount("back", &new(PLACE), "tmpfs", 0, "");
    expect(
        [FROM, HEARS, PLACE].map(|at| is_mount(&new(at))),
        [tells, tells, true],
        &format!("who hears of {name}"),
    );
    must(unmount(&new(PLACE), 0), PLACE);
    // What is below it would go at the others too.
    mount("none", PLACE, "", MS_PRIVATE | MS_REC, "");
    must(unmount(PLACE, DETACH), PLACE);
    must(fs::remove_dir(new(FROM)), FROM);
}

/// Has threads that make trees, put them somewhere, close them and end with
/// them, wherever a start finds them. Each look finds that all did more.
fn never_rests() -> impl FnMut() {
    static DONE: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    must(call(Sys::setpgid, [0, 0]), "setpgid");
    must(unshare(CLONE_NEWNS), "unshare");
    mount("none", "/", "", MS_PRIVATE | MS_REC, "");
    let turns: [fn(); 3] = [
        || {
            let tree = copy(FROM, true);
            must(attach(number(&tree), THEIRS), "move_mount");
            let read = fs::read_to_string(format!("{THEIRS}/file"));
            expect(must(read, THEIRS), "from".to_owned(), "a file of a tree");
            must(unmount(THEIRS, DETACH), THEIRS);
        },
        || {
            let tree = copy(FROM, true);
            let mut read = String::new();
            let file = must(File::open(within(&tree, "file")), "a file of a tree");
            drop(tree);
            must((&file).read_to_string(&mut read), "a file of a tree");
            expect(read, "from".to_owned(), "a file whose tree is gone");
        },
        || {
            let child = sys::spawn(|| {
                let tree = copy(FROM, true);
                expect(names(&within(&tree, "")).len() >= 2, true, "a tree");
                std::mem::forget(tree);
                0
            });
            expect(sys::wait(child), 0, "one that ends with its tree");
        },
    ];
    for (turn, done) in turns.into_iter().zip(&DONE) {
        thread::spawn(move || loop {
            turn();
            done.fetch_add(1, Ordering::Relaxed);
        });
    }
    let mut last = [0; 3];
    move || {
        let now = || [0, 1, 2].map(|at| DONE[at].load(Ordering::Relaxed));
        while !now().iter().zip(&last).all(|(now, last)| now > last) {
            thread::sleep(Duration::from_millis(1));
        }
        last = now();
    }
}
