//! Files get their times from a clock that goes in steps, so what happens to
//! several in one step has one time. Who looks at a file in between still
//! sees by its times that it changed since, and no change is older than one
//! before it, also of another file on another filesystem. On the disk, on a
//! tmpfs and through an overlay.

use std::fs::{self, File, FileTimes, OpenOptions, Permissions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::time::{Duration, SystemTime};

use cases::fail;
use cases::namespaces::umount;
use cases::overlays::{expect, must, set_attribute, Layers};
use cases::raw::{at, call, text, Sys, EOPNOTSUPP};

const ROUNDS: u32 = 50;
const HOME: &str = "/times-in-steps";

/// Seconds and nanoseconds.
type Time = (i64, i64);

/// `mtime` and `ctime`.
fn times(path: &str) -> (Time, Time) {
    let stat = must(fs::symlink_metadata(path), path);
    let mtime = (stat.mtime(), stat.mtime_nsec());
    (mtime, (stat.ctime(), stat.ctime_nsec()))
}

/// Which of the times a change sets.
#[derive(Clone, Copy, PartialEq)]
enum Sets {
    Both,
    Changed,
}

/// Looks at `paths`, makes the change `what` and fails unless all of them
/// have later times.
fn shows(what: &str, paths: &[(&str, Sets)], change: impl FnOnce()) {
    let before: Vec<_> = paths.iter().map(|(path, _)| times(path)).collect();
    change();
    for ((path, sets), before) in paths.iter().zip(before) {
        let after = times(path);
        let is_later = match sets {
            Sets::Both => after.0 > before.0 && after.1 > before.1,
            Sets::Changed => after.0 == before.0 && after.1 > before.1,
        };
        if !is_later {
            fail(format!(
                "{what} left {path} at {after:?}, seen before at {before:?}"
            ));
        }
    }
}

/// Every kind of change of a file in `dir` and of `dir` shows.
fn changes_show(dir: &str) {
    use Sets::{Both, Changed};
    let (path, other) = (format!("{dir}/file"), format!("{dir}/other"));
    let sub = format!("{dir}/sub");
    let moved = format!("{sub}/moved");
    must(fs::create_dir(&sub), "mkdir");
    let mut open = OpenOptions::new();
    open.read(true).write(true).create_new(true);
    for round in 0..ROUNDS {
        let mut file = None;
        shows("a create", &[(dir, Both)], || {
            file = Some(must(open.open(&path), "create"));
        });
        let Some(file) = file else { unreachable!() };
        let one: &[(&str, Sets)] = &[(&path, Both)];
        shows("a first write", one, || {
            must(file.write_all_at(b"some", 0), "write");
        });
        shows("a write", one, || {
            must(file.write_all_at(b"more", 0), "write");
        });
        must(file.sync_all(), "fsync");
        shows("a write after an fsync", one, || {
            must(file.write_all_at(b"last", 0), "write");
        });
        shows("a longer file", one, || {
            must(file.set_len(10_000), "ftruncate");
        });
        shows("a shorter file", one, || must(file.set_len(3), "ftruncate"));
        shows("a touch", one, || {
            let now: [i64; 4] = [0, 1_073_741_823, 0, 1_073_741_823];
            let path = text(&path);
            let args = [cases::raw::CWD, at(&path), now.as_ptr() as u64, 0];
            must(call(Sys::utimensat, args), "utimensat");
        });
        let one: &[(&str, Sets)] = &[(&path, Changed)];
        shows("a chmod", one, || {
            let mode = Permissions::from_mode(0o600 + round % 2);
            must(fs::set_permissions(&path, mode), "chmod");
        });
        shows("an attribute", one, || {
            must(set_attribute(&path, "trusted.round", b"1"), "setxattr");
        });
        shows("a link", &[(&path, Changed), (dir, Both)], || {
            must(fs::hard_link(&path, &other), "link");
        });
        shows("an unlink", &[(&path, Changed), (dir, Both)], || {
            must(fs::remove_file(&other), "unlink");
        });
        shows("a rename", &[(dir, Both), (&sub, Both)], || {
            must(fs::rename(&path, &moved), "rename");
        });
        must(fs::remove_file(&moved), "unlink");
    }
    must(fs::remove_dir(&sub), "rmdir");
}

/// Room, zeros and a hole each show in both times of a file in `dir`, on a
/// filesystem whose files have blocks: room in a tmpfs shows in neither.
fn room_shows(dir: &str) {
    const KEEP_SIZE: u64 = 1;
    const PUNCH_HOLE: u64 = 2;
    const ZERO_RANGE: u64 = 0x10;
    let path = format!("{dir}/room");
    let file = must(File::create(&path), "create");
    must(file.write_all_at(&[1; 8192], 0), "write");
    let space = |mode| call(Sys::fallocate, [file.as_raw_fd() as u64, mode, 0, 8192]);
    // Cairn has no blocks without data, so it makes holes alone.
    let has_room = space(0) != Err(EOPNOTSUPP);
    for _ in 0..ROUNDS {
        for (what, mode) in [
            ("room", 0),
            ("room that is there", KEEP_SIZE),
            ("zeros", ZERO_RANGE),
            ("a hole", PUNCH_HOLE | KEEP_SIZE),
        ] {
            if has_room || mode & PUNCH_HOLE != 0 {
                shows(what, &[(&path, Sets::Both)], || {
                    must(space(mode), what);
                });
            }
        }
    }
    must(fs::remove_file(&path), "unlink");
}

/// What a program sets is what it reads, and the next write takes it away.
fn set_times_stay(dir: &str) {
    let path = format!("{dir}/set");
    let file = must(File::create(&path), "create");
    let (secs, nanos) = (1_000_000_000, 123_456_789);
    let set = SystemTime::UNIX_EPOCH + Duration::new(secs, nanos);
    let far = SystemTime::UNIX_EPOCH + Duration::new(4_000_000_000, 1);
    for _ in 0..ROUNDS {
        for (time, want) in [
            (far, (4_000_000_000, 1)),
            (set, (secs as i64, i64::from(nanos))),
        ] {
            let times_to_set = FileTimes::new().set_modified(time).set_accessed(time);
            must(file.set_times(times_to_set), "futimens");
            let stat = must(file.metadata(), "stat");
            expect((stat.mtime(), stat.mtime_nsec()), want, "the mtime set");
            expect((stat.atime(), stat.atime_nsec()), want, "the atime set");
            must(file.write_all_at(b"x", 0), "write");
            let (mtime, ctime) = times(&path);
            if mtime == want || mtime > ctime {
                fail(format!("a write left the mtime {mtime:?}, ctime {ctime:?}"));
            }
        }
    }
    must(fs::remove_file(&path), "unlink");
}

/// A file that changes after another is not the older one of the two, even if
/// that got a time between two steps. Nor is a new file.
fn in_order(first: &str, second: &str) {
    let (one, two) = (format!("{first}/one"), format!("{second}/two"));
    let new = format!("{second}/new");
    let file = must(File::create(&one), "create");
    let then = must(File::create(&two), "create");
    for _ in 0..4 * ROUNDS {
        // The second look and the write before it are in one step most times.
        times(&one);
        must(file.write_all_at(b"1", 0), "write");
        times(&one);
        must(file.write_all_at(b"2", 0), "write");
        must(then.write_all_at(b"3", 0), "write");
        must(File::create(&new), "create");
        let (before, after, made) = (times(&one).0, times(&two).0, times(&new).0);
        if after < before || made < after {
            fail(format!(
                "{one} is from {before:?}, {two} written later from {after:?}, {new} from {made:?}"
            ));
        }
        must(fs::remove_file(&new), "unlink");
    }
    must(fs::remove_file(&one), "unlink");
    must(fs::remove_file(&two), "unlink");
}

/// Files that nobody looks at in between get the time of the step.
fn in_steps(dir: &str) {
    let path = |name: &str| format!("{dir}/{name}");
    let mut same = 0;
    for _ in 0..4 * ROUNDS {
        for name in ["a", "b"] {
            must(File::create(path(name)), "create");
        }
        same += u32::from(times(&path("a")).0 == times(&path("b")).0);
        for name in ["a", "b"] {
            must(fs::remove_file(path(name)), "unlink");
        }
    }
    if same == 0 {
        fail(format!("no two files of {dir} have one time"));
    }
}

fn main() {
    let layers = Layers::new(HOME);
    let (disk, memory) = (layers.at("disk"), layers.at("memory"));
    must(fs::create_dir(&disk), "mkdir");
    must(fs::create_dir(&memory), "mkdir");
    let (kind, on) = (text("tmpfs"), text(&memory));
    must(
        call(Sys::mount, [at(&kind), at(&on), at(&kind), 0, 0]),
        "mount",
    );
    layers.mount("");
    let merged = layers.at("merged");

    for dir in [&disk, &memory, &merged] {
        changes_show(dir);
        set_times_stay(dir);
        in_steps(dir);
    }
    room_shows(&disk);
    for (first, second) in [
        (&disk, &disk),
        (&disk, &memory),
        (&memory, &disk),
        (&merged, &memory),
    ] {
        in_order(first, second);
    }

    layers.unmount();
    must(umount(&memory, 0), "umount");
    must(fs::remove_dir_all(HOME), "the end");
}
