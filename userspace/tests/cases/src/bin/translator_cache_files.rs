//! Which file the translations of a program go into, and what is left of it
//! after two processes ended at once, with no room and in a full directory.
use cases::{
    identity::must,
    raw::{self, Sys},
    translator::{
        self, cache_counts, installed_once, make_cache_dir, set_modified, snapshots, CACHE,
        FOREIGN, LOG, STEM, TRANSLATOR,
    },
};
use std::{
    fs,
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
};
epitaph::native!();

const DIR: &str = "/tmp/translations-files";
const PROGRAM: &str = "/tmp/program";
const ARG: &str = "123456789012345";
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const RLIMIT_FSIZE: u64 = 1;

fn fixture(name: &str) -> String {
    format!("/bin/{name}-{FOREIGN}")
}

fn install(source: &str, path: &str) {
    let new = format!("{path}.new");
    must(fs::copy(source, &new), "copy a program");
    must(
        fs::set_permissions(&new, fs::Permissions::from_mode(0o755)),
        "make it executable",
    );
    must(fs::rename(&new, path), "put it in place");
}

fn mount(source: &str, target: &str, kind: &str, flags: u64, data: &str) {
    let [source, target, kind, data] = [source, target, kind, data].map(raw::text);
    let args = [
        raw::at(&source),
        raw::at(&target),
        raw::at(&kind),
        flags,
        raw::at(&data),
    ];
    must(raw::call(Sys::mount, args), "mount");
}

fn unmount(target: &str) {
    let target = raw::text(target);
    must(raw::call(Sys::umount2, [raw::at(&target), 0]), "unmount");
}

/// Runs to the end whatever becomes of the translations, and says whether
/// they were saved.
fn saved(command: &mut Command) -> bool {
    let output = must(command.env(CACHE, DIR).env(LOG, "1").output(), "run");
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{} {log}", output.status);
    assert!(log.contains("dirty="), "{log}");
    log.contains("dirty=false")
}

/// A program has one file, whatever it is called and however often it runs.
/// One that takes its place gets another.
fn replaced() {
    make_cache_dir(DIR, 0o700);
    install(&fixture("c"), PROGRAM);
    let first = cache_counts(DIR, PROGRAM, &[ARG]);
    assert!(first.0 > 0 && first.1 == 0, "{first:?}");
    let [file]: [PathBuf; 1] = snapshots(DIR).try_into().unwrap();
    let before = fs::metadata(&file).unwrap();
    must(
        std::os::unix::fs::symlink(PROGRAM, "/tmp/program-link"),
        "link",
    );
    let again = cache_counts(DIR, "/tmp/program-link", &[ARG]);
    fs::remove_file("/tmp/program-link").unwrap();
    assert!(again.0 == 0 && again.1 > 0, "{again:?}");
    let after = fs::metadata(&file).unwrap();
    assert_eq!(
        (before.ino(), before.mtime_nsec()),
        (after.ino(), after.mtime_nsec()),
        "a run without anything new wrote the file"
    );

    // Another program, then the same one under a new inode.
    install(&fixture("threads"), PROGRAM);
    assert_eq!(cache_counts(DIR, PROGRAM, &["f"]).1, 0, "another program");
    assert_eq!(snapshots(DIR).len(), 2);
    install(&fixture("c"), PROGRAM);
    assert_eq!(cache_counts(DIR, PROGRAM, &[ARG]).1, 0, "a new inode");
    assert_eq!(snapshots(DIR).len(), 3);
    // Written in place, with the times that it had.
    let mut contents = fs::read(PROGRAM).unwrap();
    contents.push(0);
    let modified = fs::metadata(PROGRAM).unwrap().mtime();
    fs::write(PROGRAM, contents).unwrap();
    set_modified(PROGRAM, modified);
    assert_eq!(cache_counts(DIR, PROGRAM, &[ARG]).1, 0, "written in place");
    assert_eq!(snapshots(DIR).len(), 4);
    assert_eq!(fs::metadata(&file).unwrap().ino(), before.ino());
}

/// Two builds of the translator that share a directory do not take each
/// other's files away.
fn builds() {
    const OTHER: &str = "/tmp/translator";
    // The kind of the note and its owner, and the build ID after them.
    const NOTE: &[u8] = b"\x14\0\0\0\x03\0\0\0GNU\0";
    make_cache_dir(DIR, 0o700);
    let mut contents = fs::read(TRANSLATOR).unwrap();
    let mut notes = contents.windows(NOTE.len());
    let id = notes.position(|bytes| bytes == NOTE).unwrap() + NOTE.len();
    contents[id] ^= 1;
    fs::write(OTHER, contents).unwrap();
    fs::set_permissions(OTHER, fs::Permissions::from_mode(0o755)).unwrap();

    let small = fixture("c");
    let first = cache_counts(DIR, &small, &[ARG]);
    translator::install(OTHER);
    let other = [(); 2].map(|()| cache_counts(DIR, &small, &[ARG]));
    translator::install(TRANSLATOR);
    assert_eq!((other[0].0, other[0].1), (first.0, 0), "another build");
    assert_eq!(other[1].0, 0, "the other build again");
    assert_eq!(cache_counts(DIR, &small, &[ARG]).0, 0, "the first again");
    assert_eq!(snapshots(DIR).len(), 2);
    fs::remove_file(OTHER).unwrap();
}

/// Two roots have different programs at one path and share the directory.
fn containers() {
    make_cache_dir(DIR, 0o700);
    let run = |root: &str, args: &[&str]| {
        let root = raw::text(root);
        let mut command = Command::new("/c");
        command.args(args).env(CACHE, "/cache").env(LOG, "1");
        // SAFETY: chroot and chdir take a string that the closure owns.
        unsafe {
            command.pre_exec(move || {
                raw::call(Sys::chroot, [raw::at(&root)])
                    .map(drop)
                    .map_err(std::io::Error::from_raw_os_error)?;
                std::env::set_current_dir("/")
            });
        }
        let output = must(command.output(), "run in a root");
        let log = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{} {log}", output.status);
        log
    };
    let roots = [("c", ARG), ("threads", "f")].map(|(name, arg)| {
        let root = format!("/tmp/root-{name}");
        for dir in ["", "/cache", "/dev", "/proc"] {
            fs::create_dir(format!("{root}{dir}")).unwrap();
        }
        install(&fixture(name), &format!("{root}/c"));
        mount(DIR, &format!("{root}/cache"), "", MS_BIND, "");
        mount("/dev", &format!("{root}/dev"), "", MS_BIND, "");
        mount("proc", &format!("{root}/proc"), "proc", 0, "");
        (root, arg)
    });
    for expected in ["restored=0 ", "generated=0 "] {
        for (root, arg) in &roots {
            let log = run(root, &[arg]);
            assert!(log.contains(expected), "{root}: {log}");
        }
        assert_eq!(snapshots(DIR).len(), 2);
    }
    for (root, _) in &roots {
        for dir in ["cache", "dev", "proc"] {
            unmount(&format!("{root}/{dir}"));
        }
        fs::remove_dir_all(root).unwrap();
    }
}

/// Of processes that end at the same time one has the last word about their
/// file. What the others made is there after another run, and none leaves
/// half a file. Each part of the program is large enough to write it for.
fn together() {
    let program = fixture("parts");
    let parts = ["1", "2", "3", "4"];
    for round in 0..8 {
        make_cache_dir(DIR, 0o700);
        let children: Vec<_> = (0..8)
            .map(|i| {
                let mut command = Command::new(&program);
                command.arg(parts[i % 4]).env(CACHE, DIR);
                must(command.spawn(), "start")
            })
            .collect();
        for mut child in children {
            assert!(child.wait().unwrap().success());
        }
        assert_eq!(fs::read_dir(DIR).unwrap().count(), 1, "round {round}");
        let runs = parts.map(|part| cache_counts(DIR, &program, &[part]));
        assert!(
            runs.iter().any(|run| run.0 == 0 && run.1 > 64),
            "round {round}: nothing was saved {runs:?}"
        );
        for part in parts {
            let (generated, restored, _) = cache_counts(DIR, &program, &[part]);
            assert!(
                generated == 0 && restored > 64,
                "round {round}: part {part} made {generated} again and found {restored}"
            );
        }
        assert_eq!(fs::read_dir(DIR).unwrap().count(), 1, "round {round}");
    }
}

/// A place that takes no more costs the translations and nothing else.
fn no_room() {
    make_cache_dir(DIR, 0o700);
    let small = fixture("c");
    mount("none", DIR, "tmpfs", 0, "size=4k,mode=700");
    assert!(!saved(Command::new(&small).arg(ARG)));
    assert_eq!(fs::read_dir(DIR).unwrap().count(), 0, "left half a file");

    // There is room for one file and not for another beside it.
    mount("none", DIR, "tmpfs", MS_REMOUNT, "size=64m,mode=700");
    assert!(saved(Command::new(&small).arg(ARG)));
    let [file]: [PathBuf; 1] = snapshots(DIR).try_into().unwrap();
    let contents = fs::read(&file).unwrap();
    let size = contents.len().next_multiple_of(4096) + 4096;
    let limit = format!("size={size},mode=700");
    mount("none", DIR, "tmpfs", MS_REMOUNT, &limit);
    assert!(!saved(Command::new(fixture("threads")).arg("f")));
    assert_eq!(fs::read(&file).unwrap(), contents);
    assert_eq!(fs::read_dir(DIR).unwrap().count(), 1);

    let read_only = MS_REMOUNT | MS_RDONLY;
    mount("none", DIR, "tmpfs", read_only, &limit);
    set_modified_fails(&file);
    let found = cache_counts(DIR, &small, &[ARG]);
    assert!(found.0 == 0 && found.1 > 0, "{found:?}");
    assert!(!saved(Command::new(fixture("threads")).arg("f")));
    unmount(DIR);

    // A write past the limit on the size of a file raises SIGXFSZ, which ends
    // the program. The translator reads the limit first and writes nothing
    // that would pass it.
    make_cache_dir(DIR, 0o700);
    let mut limited = Command::new(&small);
    // SAFETY: the array lives through the call, which only reads it.
    unsafe {
        limited.arg(ARG).pre_exec(|| {
            let limit = [4096u64; 2];
            raw::call(Sys::prlimit64, [0, RLIMIT_FSIZE, limit.as_ptr() as u64, 0])
                .map(drop)
                .map_err(std::io::Error::from_raw_os_error)
        });
    }
    assert!(!saved(&mut limited));
    assert_eq!(fs::read_dir(DIR).unwrap().count(), 0);
}

fn set_modified_fails(path: &Path) {
    let file = fs::File::open(path).unwrap();
    assert!(file.set_modified(std::time::SystemTime::now()).is_err());
}

/// What was used longest ago makes room, and using a file counts.
fn bounded() {
    const LARGE: u64 = 200 << 20;
    const DAY: i64 = 86400;
    make_cache_dir(DIR, 0o700);
    let small = fixture("c");
    cache_counts(DIR, &small, &[ARG]);
    let [own]: [PathBuf; 1] = snapshots(DIR).try_into().unwrap();
    let now = fs::metadata(&own).unwrap().mtime();
    let plant = |name: String, days: i64| {
        let path = format!("{DIR}/{name}");
        let file = fs::File::create(&path).unwrap();
        file.set_len(LARGE).unwrap();
        set_modified(&path, now - days * DAY);
        PathBuf::from(path)
    };
    let name = |digits: u64| format!("{STEM}.{digits:016x}.{digits:016x}");
    let oldest = plant(name(1), 9);
    let older = plant(name(2), 8);
    let newer = plant(name(3), 2);
    let foreign = plant("units-arm.precious".into(), 30);
    // Its own was used before all of them, but is about to be used.
    set_modified(own.to_str().unwrap(), now - 10 * DAY);
    assert_eq!(cache_counts(DIR, &small, &[ARG]).0, 0);
    let used = fs::metadata(&own).unwrap().mtime();
    assert!(used >= now, "used {used}, a day after {now}");
    assert!(oldest.exists(), "a run that wrote nothing removed files");
    cache_counts(DIR, &fixture("threads"), &["f"]);
    assert!(!oldest.exists() && older.exists() && newer.exists());
    assert!(own.exists() && foreign.exists());

    // What a writer has not finished takes room as well.
    let unfinished = plant(format!("{STEM}.tmp.{:016x}.{:016x}", 1, 1), 0);
    let last = plant(name(4), 1);
    cache_counts(DIR, &fixture("parts"), &["1"]);
    assert!(!older.exists() && !newer.exists() && last.exists());
    assert!(unfinished.exists());
}

/// Nobody asks again for the translations of a library that an update took
/// away. They go after a month, however much room there is.
fn forgotten() {
    const DAY: i64 = 86400;
    make_cache_dir(DIR, 0o700);
    install(&fixture("c"), PROGRAM);
    cache_counts(DIR, PROGRAM, &[ARG]);
    let [old]: [PathBuf; 1] = snapshots(DIR).try_into().unwrap();
    let now = fs::metadata(&old).unwrap().mtime();
    install(&fixture("c"), PROGRAM);
    for (days, new, arg) in [(29, "threads", "f"), (31, "parts", "1")] {
        set_modified(old.to_str().unwrap(), now - days * DAY);
        cache_counts(DIR, &fixture(new), &[arg]);
        assert_eq!(old.exists(), days < 30, "after {days} days");
    }
    assert_eq!(snapshots(DIR).len(), 2);
}

fn main() {
    installed_once(|| {
        replaced();
        builds();
        containers();
        together();
        no_room();
        bounded();
        forgotten();
        fs::remove_dir_all(DIR).unwrap();
        fs::remove_file(PROGRAM).unwrap();
    });
}
