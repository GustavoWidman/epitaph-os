//! `FIFREEZE` and `FITHAW`, on a filesystem in a loop device: writers wait
//! and readers do not, the disk is as if unmounted and gets no writes, and
//! an unmount leaves it frozen for the next mount to thaw.

use std::ffi::{c_char, c_int, c_ulong, c_void};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::memory::Region;
use disk::device::{Aligned, O_DIRECT};

const FIFREEZE: c_ulong = 0xc004_5877;
const FITHAW: c_ulong = 0xc004_5878;
const MS_RDONLY: c_ulong = 1;
const MS_REMOUNT: c_ulong = 32;
const EPERM: i32 = 1;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

const IMAGE: &str = "/freeze.img";
const COPY: &str = "/freeze-copy.img";
const ROOT: &str = "/freeze";

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn seteuid(user: u32) -> c_int;
    fn sync();
    fn mount(
        source: *const c_char,
        target: *const c_char,
        kind: *const c_char,
        flags: c_ulong,
        data: *const c_void,
    ) -> c_int;
}

fn control(file: &File, request: c_ulong) -> io::Result<()> {
    // SAFETY: neither request reads its argument.
    match unsafe { ioctl(file.as_raw_fd(), request, 0) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Fails, after a thaw, as a program with a waiting writer cannot end.
fn give_up(why: String) -> ! {
    if let Ok(root) = File::open(ROOT) {
        let _ = control(&root, FITHAW);
    }
    fail(why)
}

fn must<T>(result: io::Result<T>, what: &str) -> T {
    result.unwrap_or_else(|err| give_up(format!("{what}: {err}")))
}

fn refused(file: &File, request: c_ulong, errno: i32, what: &str) {
    match control(file, request) {
        Err(err) if err.raw_os_error() == Some(errno) => {}
        other => give_up(format!("{what}: {other:?}, errno {errno} expected")),
    }
}

fn run(tool: &str, args: &[&str]) -> String {
    let output = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .output();
    let output = must(output, tool);
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.status.success() {
        let errors = String::from_utf8_lossy(&output.stderr);
        give_up(format!("{tool} {args:?}: {text}{errors}"));
    }
    text
}

fn main() {
    must(fs::create_dir(ROOT), "mkdir");
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(64 << 20), "the image's size");
    drop(image);
    run("mkfs.ext4", &["-q", "-F", IMAGE]);
    let disk = run("losetup", &["--find", "--show", IMAGE]);
    let disk = disk.trim();
    run("mount", &["-t", "ext4", disk, ROOT]);
    let root = must(File::open(ROOT), "opening the filesystem");

    // SAFETY: the program has one thread, and takes its user back.
    unsafe { seteuid(1000) };
    let as_user = control(&root, FIFREEZE).map_err(|err| err.raw_os_error());
    // SAFETY: as above.
    unsafe { seteuid(0) };
    if as_user != Err(Some(EPERM)) {
        give_up(format!("FIFREEZE as a user: {as_user:?}"));
    }
    refused(&root, FITHAW, EINVAL, "a thaw before any freeze");
    let proc = must(File::open("/proc"), "opening /proc");
    refused(&proc, FIFREEZE, EOPNOTSUPP, "a freeze of proc");
    refused(&proc, FITHAW, EINVAL, "a thaw of proc");

    holds_writers(&root, disk);
    leaves_names_to_others(&root);
    beside_remounts(&root, disk);
    outlives_an_unmount(root, disk);
    run("umount", &[ROOT]);
    run("losetup", &["-d", disk]);
    run("e2fsck", &["-fn", IMAGE]);
    must(fs::remove_file(IMAGE), "removing the image");
    must(fs::remove_dir(ROOT), "rmdir");
}

/// How many sectors the disk has written.
fn written(disk: &str) -> u64 {
    let name = disk.trim_start_matches("/dev/");
    let stat = must(fs::read_to_string("/proc/diskstats"), "/proc/diskstats");
    let line = stat
        .lines()
        .find(|line| line.split_whitespace().nth(2) == Some(name));
    let field = line.and_then(|line| line.split_whitespace().nth(9)?.parse().ok());
    field.unwrap_or_else(|| give_up(format!("no {name} in {stat}")))
}

fn holds_writers(root: &File, disk: &str) {
    // Past the interval at which commits come by themselves. The program must
    // be over before the runner ends it, as it cannot die while its writers
    // wait.
    const FROZEN: Duration = Duration::from_millis(5200);
    const WRITERS: usize = 4;
    let path = &|name: &str| format!("{ROOT}/{name}");
    must(fs::write(path("kept"), [7; 100_000]), "writing");
    must(fs::write(path("mapped"), [1; 4096]), "writing");
    must(fs::write(path("direct"), [1; 1 << 20]), "writing");
    let over = AtomicBool::new(false);
    let done = [const { AtomicU64::new(0) }; WRITERS];
    let counts = || done.each_ref().map(|done| done.load(Ordering::SeqCst));
    let turns = |writer: usize, turn: &dyn Fn(u64)| {
        let mut n = 0;
        while !over.load(Ordering::SeqCst) {
            turn(n);
            n += 1;
            done[writer].store(n, Ordering::SeqCst);
        }
    };
    let turns = &turns;
    thread::scope(|scope| {
        scope.spawn(move || {
            turns(0, &|n| {
                let name = path(&format!("new{}", n % 50));
                must(fs::write(&name, vec![n as u8; 9000]), "writing a file");
                if n % 3 == 0 {
                    must(fs::remove_file(&name), "removing a file");
                }
            })
        });
        scope.spawn(move || {
            let file = must(
                File::options().append(true).create(true).open(path("log")),
                "opening a log",
            );
            turns(1, &|n| {
                must(io::Write::write(&mut &file, &[n as u8; 100]), "appending");
                if n % 1000 == 999 {
                    must(file.set_len(0), "truncating");
                }
            })
        });
        scope.spawn(move || {
            let file = File::options().read(true).write(true).open(path("mapped"));
            let file = must(file, "opening a file to map");
            let map = Region::map(1, 3, 1, file.as_raw_fd());
            let map = must(map.map_err(io::Error::from_raw_os_error), "mmap");
            turns(2, &|n| {
                // SAFETY: the page is mapped for writing.
                unsafe { map.page(0).write_volatile(n as u8) };
                // The page becomes clean, and the next store faults.
                must(file.sync_data(), "fdatasync");
            })
        });
        scope.spawn(move || {
            let mut options = File::options();
            let file = options
                .write(true)
                .custom_flags(O_DIRECT)
                .open(path("direct"));
            let file = must(file, "opening a file for direct writes");
            turns(3, &|n| {
                let data = Aligned::from(&[n as u8; 8192]);
                must(
                    file.write_all_at(&data, (n % 128) * 8192),
                    "writing directly",
                );
            })
        });
        thread::sleep(Duration::from_millis(100));

        if let Err(err) = control(root, FIFREEZE) {
            over.store(true, Ordering::SeqCst);
            give_up(format!("FIFREEZE: {err}"));
        }
        let start = Instant::now();
        refused(root, FIFREEZE, EBUSY, "a second freeze");
        // Whoever was in a call that needed no change has come to one.
        thread::sleep(Duration::from_millis(100));
        let (counted, sectors) = (counts(), written(disk));
        // SAFETY: a plain call.
        unsafe { sync() };
        let kept = fs::read(path("kept"));
        if !kept.is_ok_and(|kept| kept == [7; 100_000]) {
            give_up("a read of the frozen filesystem failed".into());
        }
        must(fs::copy(IMAGE, COPY), "copying the disk");
        thread::sleep(FROZEN.saturating_sub(start.elapsed()));
        if counts() != counted {
            give_up(format!("writers went on: {counted:?}, then {:?}", counts()));
        }
        if written(disk) != sectors {
            give_up(format!("{} sectors written", written(disk) - sectors));
        }
        let options = ["-o", "remount,ro", ROOT];
        let remounted = Command::new("/nix/profile/disk/mount")
            .args(options)
            .output();
        if must(remounted, "mount").status.success() {
            give_up("a frozen filesystem was remounted".into());
        }
        if let Err(err) = control(root, FITHAW) {
            give_up(format!("FITHAW: {err}"));
        }
        refused(root, FITHAW, EINVAL, "a second thaw");
        for _ in 0..1000 {
            let now = counts();
            if now.iter().zip(&counted).all(|(now, then)| now > then) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let now = counts();
        over.store(true, Ordering::SeqCst);
        if now.iter().zip(&counted).any(|(now, then)| now <= then) {
            give_up(format!("writers still wait: {counted:?}, then {now:?}"));
        }
    });
    // The copy needs no recovery.
    let about = run("dumpe2fs", &["-h", COPY]);
    if about.contains("needs_recovery") {
        fail(format!("the frozen disk has a journal to replay: {about}"));
    }
    run("e2fsck", &["-fn", COPY]);
    must(fs::remove_file(COPY), "removing the copy");
}

/// Who waits to change names in the frozen filesystem, also through an
/// overlay, keeps nobody from looking for others there or from changing those
/// of another filesystem.
fn leaves_names_to_others(root: &File) {
    const MERGED: &str = "/freeze-merged";
    const ELSEWHERE: &str = "/freeze-elsewhere";
    let path = |name: &str| format!("{ROOT}/{name}");
    for dir in ["names", "lower", "upper", "work"] {
        must(fs::create_dir(path(dir)), "mkdir");
    }
    for file in ["names/gone", "names/old", "names/unseen", "lower/below"] {
        must(fs::write(path(file), file), "writing");
    }
    must(fs::create_dir(MERGED), "mkdir");
    let layers = format!("lowerdir={ROOT}/lower,upperdir={ROOT}/upper,workdir={ROOT}/work");
    run(
        "mount",
        &["-t", "overlay", "-o", &layers, "overlay", MERGED],
    );
    // SAFETY: a plain call.
    unsafe { sync() };
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");

    must(control(root, FIFREEZE), "FIFREEZE");
    let over = AtomicUsize::new(0);
    let (done, others) = mpsc::channel();
    let look = || {
        fs::read(path("names/unseen"))?;
        fs::write(ELSEWHERE, "x")?;
        fs::rename(ELSEWHERE, format!("{ELSEWHERE}-2"))?;
        fs::remove_file(format!("{ELSEWHERE}-2"))
    };
    let changes: [&(dyn Fn() -> io::Result<()> + Sync); 4] = [
        &|| fs::remove_file(path("names/gone")),
        &|| fs::rename(path("names/old"), path("names/new")),
        &|| fs::write(path("names/made"), "x"),
        &|| fs::remove_file(format!("{MERGED}/below")),
    ];
    thread::scope(|scope| {
        for change in changes {
            let over = &over;
            scope.spawn(move || {
                must(change(), "a change after the thaw");
                over.fetch_add(1, Ordering::SeqCst);
            });
        }
        thread::sleep(Duration::from_millis(100));
        scope.spawn(move || done.send(look()));
        match others.recv_timeout(Duration::from_secs(1)) {
            Ok(looked) => must(looked, "names beside a frozen change"),
            Err(_) => give_up("changes that wait for a thaw hold up others".into()),
        }
        if over.load(Ordering::SeqCst) != 0 {
            give_up("names changed in a frozen filesystem".into());
        }
        must(control(root, FITHAW), "FITHAW");
    });
    run("umount", &[MERGED]);
    must(fs::remove_dir(MERGED), "rmdir");
}

/// Remounts the filesystem read-only or for writes, with mount(2) alone.
fn remount(read_only: bool) -> io::Result<()> {
    let flags = MS_REMOUNT | if read_only { MS_RDONLY } else { 0 };
    let (none, at) = (c"none".as_ptr(), c"/freeze".as_ptr());
    // SAFETY: the strings end in a zero, and ext4 takes no data as no options.
    match unsafe { mount(none, at, none, flags, std::ptr::null()) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// A freeze that runs beside a remount comes before it or after it: in
/// either case the disk gets nothing once the freeze is over. The freezes
/// begin all along the time that a remount takes, whose last write is at the
/// end of it.
fn beside_remounts(root: &File, disk: &str) {
    const ROUNDS: u32 = 24;
    let change = |byte: u32| {
        let bytes = vec![byte as u8; 200_000];
        must(fs::write(format!("{ROOT}/remounted"), bytes), "writing");
    };
    let mut takes = Duration::MAX;
    for byte in 0..3 {
        change(byte);
        let start = Instant::now();
        must(remount(true), "a remount to read-only");
        takes = takes.min(start.elapsed());
        must(remount(false), "a remount for writes");
    }
    for round in 0..ROUNDS {
        change(round);
        let begins = Barrier::new(2);
        thread::scope(|scope| {
            let other = scope.spawn(|| {
                begins.wait();
                remount(true)
            });
            begins.wait();
            let start = Instant::now();
            while start.elapsed() < takes * round / (ROUNDS - 4) {
                thread::yield_now();
            }
            must(control(root, FIFREEZE), "FIFREEZE beside a remount");
            let sectors = written(disk);
            let remounted = other.join().expect("no panic");
            let more = written(disk) - sectors;
            must(control(root, FITHAW), "FITHAW beside a remount");
            if more != 0 {
                fail(format!(
                    "round {round}: {more} sectors written while frozen"
                ));
            }
            match remounted {
                Err(err) if err.raw_os_error() == Some(EBUSY) => {}
                other => must(other, "a remount beside a freeze"),
            }
        });
        must(remount(false), "a remount for writes");
    }
}

fn outlives_an_unmount(root: File, disk: &str) {
    if let Err(err) = control(&root, FIFREEZE) {
        give_up(format!("FIFREEZE: {err}"));
    }
    drop(root);
    run("umount", &[ROOT]);
    run("mount", &["-t", "ext4", disk, ROOT]);
    let root = must(File::open(ROOT), "opening the filesystem");
    refused(
        &root,
        FIFREEZE,
        EBUSY,
        "a freeze of what an unmount left frozen",
    );
    if let Err(err) = control(&root, FITHAW) {
        give_up(format!("FITHAW after another mount: {err}"));
    }
    must(
        fs::write(format!("{ROOT}/after"), "x"),
        "writing after a thaw",
    );
}
