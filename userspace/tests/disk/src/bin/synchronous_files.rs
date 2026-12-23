//! Files and directories that `chattr` made synchronous, with `S` and `D`:
//! each call that changes one has the disk flushed before it returns, and what
//! it changed is there after a power cut. The same calls elsewhere flush
//! nothing. Changes in a synchronous directory and freezes of its filesystem
//! do not wait for each other for ever.

use std::ffi::{c_int, c_ulong};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use cases::fail;
use cases::identity::{expect, must};
use cases::raw::{call, text, Sys, EOPNOTSUPP};
use disk::changes::Changes;
use disk::device;

const FS_IOC_GETFLAGS: c_ulong = 0x8008_6601;
const FS_IOC_SETFLAGS: c_ulong = 0x4008_6602;
const SYNC: u32 = 0x8;
const DIRSYNC: u32 = 0x1_0000;
const FS_XFLAG_SYNC: u64 = 0x20;
const EXT4_IOC_SHUTDOWN: c_ulong = 0x8004_587d;
const NOLOGFLUSH: u32 = 2;
const FIFREEZE: c_ulong = 0xc004_5877;
const FITHAW: c_ulong = 0xc004_5878;
const FREEZES: u32 = 100;

const DIR: &str = "/synchronous";
const IMAGE: &str = "/synchronous.img";
const ROOT: &str = "/synchronous-ext4";

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

fn control(file: &File, request: c_ulong, value: &mut u32) -> io::Result<()> {
    // SAFETY: the requests read or write one `u32`, or nothing.
    match unsafe { ioctl(file.as_raw_fd(), request, value) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

fn flags(path: &str) -> u32 {
    let mut flags = 0;
    let file = must(File::open(path), path);
    must(
        control(&file, FS_IOC_GETFLAGS, &mut flags),
        "FS_IOC_GETFLAGS",
    );
    flags & (SYNC | DIRSYNC)
}

fn set_flags(path: &str, change: u32) -> io::Result<()> {
    let file = must(File::open(path), path);
    let mut flags = 0;
    control(&file, FS_IOC_GETFLAGS, &mut flags)?;
    flags = flags & !(SYNC | DIRSYNC) | change;
    control(&file, FS_IOC_SETFLAGS, &mut flags)
}

fn run(tool: &str, args: &[&str]) {
    let status = Command::new(format!("/nix/profile/disk/{tool}"))
        .args(args)
        .status();
    if !must(status, tool).success() {
        fail(format!("{tool} {args:?} failed"));
    }
}

fn flushes() {
    let all = |what: &str, change: &dyn Fn(&mut Changes), synchronous: bool| {
        let mut changes = Changes::of(device::whole(device::of(DIR)));
        change(&mut changes);
        match synchronous {
            true => changes.each_flushed(what),
            false => changes.flushed_little(what),
        }
    };
    let at = |name: &str| format!("{DIR}/{name}");
    for name in ["plain", "other", "D", "S"] {
        must(fs::create_dir_all(at(name)), "mkdir");
    }
    must(set_flags(&at("D"), DIRSYNC), "D for a directory");
    must(set_flags(&at("S"), SYNC), "S for a directory");
    for name in ["plain", "D", "S"] {
        let change = |changes: &mut Changes| {
            changes.names(&at(name));
            changes.links(&at(name), &at("other"));
            changes.special(&at(name));
            changes.names_by_ring(&at(name));
        };
        all(&format!("names in {name}"), &change, name != "plain");
        must(fs::remove_dir_all(at("other")), "remove");
        must(fs::create_dir(at("other")), "mkdir");
    }

    for (dir, of_dirs, of_files) in [("D", DIRSYNC, 0), ("S", SYNC, SYNC)] {
        must(fs::create_dir(at(&format!("{dir}/dir"))), "mkdir");
        must(File::create(at(&format!("{dir}/file"))), "create");
        expect(flags(&at(&format!("{dir}/dir"))), of_dirs, "a directory's");
        expect(flags(&at(&format!("{dir}/file"))), of_files, "a file's");
    }
    for (name, synchronous) in [("plain/file", false), ("D/file", false), ("S/file", true)] {
        must(File::create(at(name)), "create");
        let change = |changes: &mut Changes| {
            changes.data(&at(name));
            changes.shape(&at(name));
            must(File::create(at(name)), "empty it");
            changes.data_by_ring(&at(name));
        };
        all(&format!("data of {name}"), &change, synchronous);
    }

    let file = at("plain/file");
    let refused = set_flags(&file, DIRSYNC).map_err(|err| err.raw_os_error());
    expect(refused, Err(Some(EOPNOTSUPP)), "D for a file");
    let mut attr = [FS_XFLAG_SYNC, 0, 0];
    let path = text(&file);
    let cwd = -100i64 as u64;
    let args = [cwd, path.as_ptr() as u64, attr.as_ptr() as u64, 24, 0];
    must(call(Sys::file_setattr, args), "file_setattr");
    expect(flags(&file), SYNC, "S of file_setattr");
    attr = [0; 3];
    let args = [cwd, path.as_ptr() as u64, attr.as_mut_ptr() as u64, 24, 0];
    must(call(Sys::file_getattr, args), "file_getattr");
    expect(attr[0], FS_XFLAG_SYNC, "S in file_getattr");
    must(set_flags(&file, 0), "neither");
    let change = |changes: &mut Changes| changes.data(&file);
    all("data of a file without S again", &change, false);
}

fn links(path: &str) -> u64 {
    must(fs::metadata(path), path).nlink()
}

/// Changes names in the synchronous directory while the filesystem freezes and
/// thaws, which ends only if nobody waits for the disk with a change under way.
fn beside_freezes(at: &(dyn Fn(&str) -> String + Sync)) {
    let root = must(File::open(ROOT), "open");
    let (over, rounds) = (AtomicBool::new(false), AtomicUsize::new(0));
    thread::scope(|scope| {
        for thread in 0..4 {
            let (over, rounds) = (&over, &rounds);
            scope.spawn(move || {
                let made = at(&format!("D/{thread}"));
                let moved = at(&format!("plain/{thread}"));
                while !over.load(Ordering::Relaxed) {
                    must(File::create_new(&made), "create");
                    must(fs::rename(&made, &moved), "rename");
                    must(fs::hard_link(&moved, &made), "link");
                    must(fs::remove_file(&made), "unlink");
                    must(fs::remove_file(&moved), "unlink");
                    rounds.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        for _ in 0..FREEZES {
            must(control(&root, FIFREEZE, &mut 0), "FIFREEZE");
            thread::sleep(Duration::from_millis(2));
            must(control(&root, FITHAW, &mut 0), "FITHAW");
            thread::sleep(Duration::from_millis(5));
        }
        over.store(true, Ordering::Relaxed);
    });
    println!("{} rounds beside {FREEZES} freezes", rounds.into_inner());
}

/// The filesystem ends with what the last call that waited for the disk left
/// there.
fn power_cut() {
    must(fs::create_dir(ROOT), "mkdir");
    let image = must(File::create(IMAGE), "the image");
    must(image.set_len(64 << 20), "the image's size");
    drop(image);
    run("mkfs.ext4", &["-q", "-F", IMAGE]);
    let mount = || run("mount", &["-t", "ext4", "-o", "loop", IMAGE, ROOT]);
    let at = |name: &str| format!("{ROOT}/{name}");
    type Change = fn(&dyn Fn(&str) -> String) -> io::Result<()>;
    type Held = fn(&dyn Fn(&str) -> String) -> bool;
    let cases: [(&str, Change, Held); 8] = [
        (
            "a new file",
            |at| File::create(at("D/new")).map(drop),
            |at| fs::exists(at("D/new")).unwrap(),
        ),
        (
            "a rename",
            |at| fs::rename(at("D/new"), at("plain/new")),
            |at| fs::exists(at("plain/new")).unwrap() && !fs::exists(at("D/new")).unwrap(),
        ),
        (
            "a rename back",
            |at| fs::rename(at("plain/new"), at("D/new")),
            |at| fs::exists(at("D/new")).unwrap() && !fs::exists(at("plain/new")).unwrap(),
        ),
        (
            "another name",
            |at| fs::hard_link(at("S"), at("D/link")),
            |at| fs::exists(at("D/link")).unwrap() && links(&at("S")) == 2,
        ),
        (
            "one name less",
            |at| fs::remove_file(at("D/link")),
            |at| !fs::exists(at("D/link")).unwrap() && links(&at("S")) == 1,
        ),
        (
            "a removal",
            |at| fs::remove_file(at("D/new")),
            |at| !fs::exists(at("D/new")).unwrap(),
        ),
        (
            "a write",
            |at| {
                let file = File::options().write(true).open(at("S"))?;
                file.write_all_at(&[3; 10_000], 0)
            },
            |at| fs::read(at("S")).unwrap() == [3; 10_000],
        ),
        (
            "a truncate",
            |at| File::options().write(true).open(at("S"))?.set_len(100),
            |at| fs::read(at("S")).unwrap() == [3; 100],
        ),
    ];
    mount();
    must(fs::create_dir(at("D")), "mkdir");
    must(fs::create_dir(at("plain")), "mkdir");
    must(File::create(at("S")), "create");
    must(set_flags(&at("D"), DIRSYNC), "D");
    must(set_flags(&at("S"), SYNC), "S");
    run("umount", &[ROOT]);
    for (what, change, held) in cases {
        mount();
        must(change(&at), what);
        let root = must(File::open(ROOT), "open");
        let mut last = NOLOGFLUSH;
        must(control(&root, EXT4_IOC_SHUTDOWN, &mut last), "the shutdown");
        drop(root);
        run("umount", &[ROOT]);
        mount();
        expect(held(&at), true, what);
        expect(flags(&at("D")), DIRSYNC, "D after another mount");
        expect(flags(&at("S")), SYNC, "S after another mount");
        run("umount", &[ROOT]);
    }
    mount();
    beside_freezes(&at);
    run("umount", &[ROOT]);
    run("e2fsck", &["-fn", IMAGE]);
    must(fs::remove_file(IMAGE), "removing the image");
    must(fs::remove_dir(ROOT), "rmdir");
}

fn main() {
    let _ = fs::remove_dir_all(DIR);
    flushes();
    must(fs::remove_dir_all(DIR), "remove");
    if !disk::is_on_cairn() {
        power_cut();
    }
}
