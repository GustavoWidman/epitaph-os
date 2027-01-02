//! The times of files on a tmpfs whose clock goes in steps: changes in one
//! step have one time, unless a program looked at the file in between.

use std::sync::{
    atomic::{AtomicI64, Ordering},
    Arc, Mutex,
};

use abi::{FallocFlags, Timespec};
use vfs::{
    tmpfs::Tmpfs, Acls, Dev, FileSystem, FsContext, Host, Inode, NewNode, NodeKind, RenameMode,
    SetAttr, TimeSet, Vfs, WriteAt, PAGE_SIZE, XATTR_CREATE,
};

use crate::common;
use common::{Special, SpecialHandle};

const STEP: i64 = 1000;

/// A clock whose steps the test makes, and the exact time of the last change
/// that got one.
struct Steps {
    step: AtomicI64,
    last: Mutex<i64>,
}

impl Steps {
    fn next(&self) {
        self.step.fetch_add(STEP, Ordering::Relaxed);
    }
}

fn time(tv_nsec: i64) -> Timespec {
    Timespec { tv_sec: 7, tv_nsec }
}

impl Host for Steps {
    fn now(&self) -> Timespec {
        time(
            self.step
                .load(Ordering::Relaxed)
                .max(*self.last.lock().unwrap()),
        )
    }

    fn later(&self) -> Timespec {
        let mut last = self.last.lock().unwrap();
        *last = self.step.load(Ordering::Relaxed).max(*last) + 1;
        time(*last)
    }

    fn uuid(&self) -> [u8; 16] {
        [1; 16]
    }
}

fn mounted() -> (Arc<Steps>, Arc<Tmpfs>) {
    let clock = Arc::new(Steps {
        step: AtomicI64::new(STEP),
        last: Mutex::new(0),
    });
    let fs = Tmpfs::new(Dev::new(0, 1), clock.clone(), 0o755);
    (clock, fs)
}

fn file(dir: &Arc<dyn Inode>, name: &[u8]) -> Arc<dyn Inode> {
    let node = NewNode {
        kind: NodeKind::Regular,
        perm: 0o644,
        uid: 0,
        gid: 0,
        acls: Acls::default(),
    };
    dir.create(name, node).unwrap()
}

fn write(file: &Arc<dyn Inode>) {
    file.write_at(WriteAt::Offset(0), b"some").unwrap();
}

#[test]
fn changes_in_one_step_have_one_time() {
    let (clock, fs) = mounted();
    let root = fs.root();
    let made = file(&root, b"file");
    write(&made);
    // The kernel's own looks show nothing to a program.
    assert_eq!(made.metadata().mtime, time(STEP));
    write(&made);
    made.setxattr(b"user.some", b"value", XATTR_CREATE).unwrap();
    let meta = made.metadata();
    assert_eq!((meta.mtime, meta.ctime), (time(STEP), time(STEP)));
    clock.next();
    write(&made);
    assert_eq!(made.metadata().mtime, time(2 * STEP));
}

#[test]
fn a_change_after_a_look_shows() {
    let (_, fs) = mounted();
    let root = fs.root();
    let made = file(&root, b"file");
    let changes: [(&str, &dyn Fn()); 8] = [
        ("a write", &|| write(&made)),
        ("a chmod", &|| {
            let attr = SetAttr {
                perm: Some(0o600),
                ..SetAttr::default()
            };
            made.setattr(&attr).unwrap();
        }),
        ("a touch", &|| {
            let attr = SetAttr {
                mtime: Some(TimeSet::Now),
                ..SetAttr::default()
            };
            made.setattr(&attr).unwrap();
        }),
        ("a truncate", &|| {
            let attr = SetAttr {
                size: Some(1),
                ..SetAttr::default()
            };
            made.setattr(&attr).unwrap();
        }),
        ("an attribute", &|| {
            made.setxattr(b"user.some", b"value", XATTR_CREATE).unwrap()
        }),
        ("a link", &|| root.link(b"other", &made).unwrap()),
        ("a rename", &|| {
            root.rename(b"file", &root, b"moved", RenameMode::Replace)
                .unwrap()
        }),
        ("an unlink", &|| root.unlink(b"moved").unwrap()),
    ];
    for (what, change) in changes {
        let (before, dir) = (made.metadata_to_show(), root.metadata_to_show());
        change();
        let after = made.metadata_to_show();
        assert!(after.ctime > before.ctime, "{what}");
        assert!(after.ctime >= after.mtime, "{what}");
        if matches!(what, "a link" | "a rename" | "an unlink") {
            let now = root.metadata_to_show();
            assert!(now.mtime > dir.mtime && now.ctime > dir.ctime, "{what}");
        }
    }
}

#[test]
fn room_and_a_cut_that_leave_the_size_move_both_times() {
    const PAGE: u64 = PAGE_SIZE as u64;
    let (clock, fs) = mounted();
    let made = file(&fs.root(), b"file");
    let room = |mode, offset| made.fallocate(mode, offset, PAGE).unwrap();
    room(FallocFlags(0), 0);
    // How many pages the file has after each.
    let changes: [(&str, u64, &dyn Fn()); 3] = [
        ("room that is there", 1, &|| room(FallocFlags(0), 0)),
        ("room past the end", 2, &|| {
            room(FallocFlags::FALLOC_FL_KEEP_SIZE, 4 * PAGE)
        }),
        ("a cut at the end", 1, &|| {
            let attr = SetAttr {
                size: Some(PAGE),
                ..SetAttr::default()
            };
            made.setattr(&attr).unwrap();
        }),
    ];
    for (what, pages, change) in changes {
        clock.next();
        change();
        let meta = made.metadata();
        let now = clock.now();
        assert_eq!((meta.mtime, meta.ctime), (now, now), "{what}");
        assert_eq!(
            (meta.size, meta.blocks),
            (PAGE, pages * PAGE / 512),
            "{what}"
        );
    }
}

#[test]
fn no_file_is_older_than_what_was_there_before_it() {
    let (_, fs) = mounted();
    let root = fs.root();
    let first = file(&root, b"first");
    first.metadata_to_show();
    write(&first);
    let time = first.metadata().mtime;
    let second = file(&root, b"second");
    assert!(second.metadata().mtime >= time);
}

#[test]
fn a_time_that_was_set_is_exact() {
    let (_, fs) = mounted();
    let made = file(&fs.root(), b"file");
    for wanted in [time(9 * STEP), time(3)] {
        let before = made.metadata_to_show();
        let attr = SetAttr {
            mtime: Some(TimeSet::At(wanted)),
            ..SetAttr::default()
        };
        made.setattr(&attr).unwrap();
        let after = made.metadata_to_show();
        assert_eq!(after.mtime, wanted);
        assert!(after.ctime > before.ctime);
    }
}

#[test]
fn a_stat_is_a_look() {
    let (_, fs) = mounted();
    let vfs = Vfs::new(
        fs.clone(),
        Arc::new(SpecialHandle(Arc::new(Special::default()))),
    );
    let root = FsContext::new(vfs.root()).root();
    let looks: [(&str, &dyn Fn()); 2] = [
        ("stat", &|| _ = root.stat()),
        ("statx", &|| _ = root.statx(0)),
    ];
    for (what, look) in looks {
        look();
        let before = fs.root().metadata().mtime;
        file(&fs.root(), what.as_bytes());
        assert!(fs.root().metadata().mtime > before, "{what}");
    }
}
