//! Has programs go on with files of a FAT volume under one kernel after
//! another. The volume has no inode numbers on its disk, so whoever looks finds
//! out whether the next kernel gives a file the number that it had. Each program
//! looks itself whether all is as it was, and the first process whether the
//! kernel says the same of all of them.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, DirEntry, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{at, call, text, Sys, EAGAIN, EBUSY};
use cases::sys;
use disk::next::{self, say, Next};
use disk::stay::{
    self, compare, make, mount, unmount, Child, NODEV, NOEXEC, NOSUID, RDONLY, REMOUNT,
};
use disk::written::Rng;

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// Has this program wait.
const WAIT: &str = "wait";
/// An empty FAT volume, but for the zeros at its end.
const EMPTY: &str = "/etc/kexec-volume";
/// The sizes of the disks, a line each, of which the second gets the volume.
const DISKS: &str = "/etc/kexec-disks";
const VOLUME: &str = "/boot";
const DIRECTORY: &str = "/boot/EFI/Linux";
const OPTIONS: &str = "uid=5,gid=6,umask=027,shortname=winnt,quiet";

fn main() -> ! {
    if std::env::args().nth(1).as_deref() == Some(WAIT) {
        stay::answer(looking("/proc/self/exe"));
    }
    let next = Next::on_disk();
    must(pty::set(0, TIOCSCTTY, 0), "TIOCSCTTY");
    stay::begin();
    let disk = mount_all();
    let children = children();
    is_refused_with_a_removed_file(&next);
    let mut files = Files::default();
    for number in 1..=KERNELS {
        files.change(number);
        next.load(number);
        let before = describe(&children);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before, &describe(&children));
        children.iter().for_each(Child::look);
        files.look();
        say(&format!("the volume goes on under kernel {number}"));
    }
    children.into_iter().for_each(Child::end);
    must(unmount(VOLUME, 0), "unmounting the volume");
    mount(&disk, VOLUME, "vfat", RDONLY, "");
    files.look();
    must(unmount(VOLUME, 0), "unmounting it again");
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("a volume went on under {KERNELS} kernels"));
    loop {
        std::thread::park();
    }
}

/// Returns what the volume is on.
fn mount_all() -> String {
    let bare = NOSUID | NODEV | NOEXEC;
    for directory in ["/sys", VOLUME] {
        make(directory);
    }
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare, "");
    let disk = second_disk();
    let volume = must(fs::read(EMPTY), EMPTY);
    let mut device = must(OpenOptions::new().write(true).open(&disk), &disk);
    must(device.write_all(&volume), "writing a volume");
    must(device.sync_all(), "syncing a disk");
    drop(device);
    mount(&disk, VOLUME, "vfat", NOSUID | NODEV, OPTIONS);
    make(DIRECTORY);
    disk
}

/// The path of the second disk, which its size tells from the others.
fn second_disk() -> String {
    let sizes = must(fs::read_to_string(DISKS), DISKS);
    let wanted = sizes.lines().nth(1).expect("there are four disks");
    let is_it = |entry: &DirEntry| {
        let size = fs::read_to_string(entry.path().join("size"));
        size.is_ok_and(|size| size.trim() == wanted)
    };
    let start = Instant::now();
    loop {
        let disks = must(fs::read_dir("/sys/block"), "listing the disks");
        if let Some(disk) = disks.flatten().find(is_it) {
            let path = Path::new("/dev").join(disk.file_name());
            return path.display().to_string();
        }
        if start.elapsed() > Duration::from_secs(30) {
            fail("a disk takes too long");
        }
        sleep(Duration::from_millis(20));
    }
}

/// All that `stat` says of the file at `path` but for when it was read, of which
/// FAT has the day alone.
fn seen(path: &str) -> String {
    let of = must(fs::metadata(path), path);
    format!(
        "device {:x} ino {} mode {:o} links {} owner {}:{} size {} blocks {} changed {}.{}",
        of.dev(),
        of.ino(),
        of.mode(),
        of.nlink(),
        of.uid(),
        of.gid(),
        of.size(),
        of.blocks(),
        of.mtime(),
        of.mtime_nsec()
    )
}

/// Finds each time what was at `path` at first.
fn looking(path: &'static str) -> impl FnMut() {
    let first = seen(path);
    move || expect(seen(path), first.clone(), "a file of the volume")
}

fn path_of(name: &str) -> String {
    format!("{DIRECTORY}/{name}")
}

fn children() -> Vec<Child> {
    vec![
        Child::new("that appends", appends),
        Child::new("in a directory", || {
            // The others change what `stat` says of the one that they are in.
            let path = path_of("nobody else is here");
            make(&path);
            must(std::env::set_current_dir(&path), &path);
            let mut look = looking(".");
            move || {
                look();
                let working = must(std::env::current_dir(), "getcwd");
                expect(working.to_str(), Some(&*path), "where it is");
            }
        }),
        Child::new("that lists a directory", lists),
        Child::new("with a lock", locks),
        running(),
    ]
}

/// Appends a line that nobody syncs, and reads it from another descriptor.
fn appends() -> impl FnMut() {
    let path = path_of("a file with a long name");
    let mut options = File::options();
    let options = options.read(true).append(true).create(true);
    let mut file = must(options.open(&path), &path);
    // Names on the volume have no case, and the first one that somebody gave
    // for a file is not the only one.
    let other = path.to_uppercase().replace("/BOOT", VOLUME);
    let mut reader = must(File::open(&other), &other);
    let (mut number, mut all) = (0, String::new());
    move || {
        number += 1;
        let line = format!("line {number}\n");
        must(file.write_all(line.as_bytes()), "writing");
        all += &line;
        let mut read = String::new();
        must(reader.read_to_string(&mut read), "reading");
        expect(read, line, "what comes next in a file");
        let has = must(fs::read_to_string(&path), &path);
        expect(&has, &all, "the bytes of a file");
        let inodes = [&file, &reader].map(|file| must(file.metadata(), "a file").ino());
        expect(inodes[0], inodes[1], "the inode of a file");
    }
}

/// Reads a directory in parts, and sees each name once.
fn lists() -> impl FnMut() {
    const FILES: usize = 200;
    const PART: usize = 1024;
    let path = path_of("listed");
    make(&path);
    let name = |number: usize| format!("a-name-of-some-length-{number:05}");
    for number in 0..FILES {
        let path = format!("{path}/{}", name(number));
        must(File::create(&path), &path);
    }
    let directory = must(File::open(&path), &path);
    let read = move || {
        let mut entries = vec![0u8; PART];
        let args = [
            directory.as_raw_fd() as u64,
            entries.as_mut_ptr() as u64,
            entries.len() as u64,
        ];
        let len = must(call(Sys::getdents64, args), "getdents64") as usize;
        entries.truncate(len);
        let mut left = &entries[..];
        let mut names = Vec::new();
        while !left.is_empty() {
            let len = u16::from_ne_bytes([left[16], left[17]]) as usize;
            let mut name = left[19..len].split(|&byte| byte == 0);
            let name = name.next().unwrap_or_default();
            names.push(String::from_utf8_lossy(name).into_owned());
            left = &left[len..];
        }
        names
    };
    let (mut number, mut all) = (0, Vec::new());
    move || {
        number += 1;
        loop {
            let names = read();
            let is_over = names.is_empty();
            all.extend(names);
            if number <= KERNELS || is_over {
                break;
            }
        }
        if number <= KERNELS {
            expect(all.len() < FILES, true, "some is left to read");
            return;
        }
        let wanted = (0..FILES).map(name).chain([".".into(), "..".into()]);
        let mut times: BTreeMap<String, i32> = wanted.map(|name| (name, -1)).collect();
        for name in all.drain(..) {
            *times.entry(name).or_default() += 1;
        }
        times.retain(|_, times| *times != 0);
        expect(
            times,
            BTreeMap::new(),
            "names that are missing or there twice",
        );
    }
}

/// Has a lock that keeps others out.
fn locks() -> impl FnMut() {
    const LOCK_EX_NB: u64 = 2 | 4;
    let path = path_of("locked");
    let lock = |file: &File| call(Sys::flock, [file.as_raw_fd() as u64, LOCK_EX_NB]);
    let file = must(File::create(&path), &path);
    must(lock(&file), "flock");
    move || {
        let other = must(File::open(&path), &path);
        expect(lock(&other), Err(EAGAIN), "a lock of another");
        must(lock(&file), "a lock that it has");
    }
}

/// Runs this program from the volume.
fn running() -> Child {
    let path = path_of("program.efi");
    must(fs::copy("/proc/self/exe", &path), &path);
    let pid = sys::spawn(|| {
        // The library would unblock the signals.
        let [name, wait] = [path.as_str(), WAIT].map(text);
        let (args, none) = ([at(&name), at(&wait), 0], [0u64]);
        let args = [at(&name), args.as_ptr() as u64, none.as_ptr() as u64];
        must(call(Sys::execve, args), "execve");
        1
    });
    let name = "that runs from the volume";
    Child { name, pid }.ready()
}

/// The disk has nothing of a removed file, so nobody could go on with it.
fn is_refused_with_a_removed_file(next: &Next) {
    let path = path_of("removed");
    must(fs::write(&path, "x"), &path);
    let file = must(File::open(&path), &path);
    must(fs::remove_file(&path), &path);
    next.load(1);
    expect(next::reboot(), Err(EBUSY), "a removed file that is open");
    let mut byte = [0];
    must(file.read_exact_at(&mut byte, 0), "reading a removed file");
}

/// What the first process has under [`DIRECTORY`], and nobody syncs.
#[derive(Default)]
struct Files {
    /// The number of each and of the kernel that made it.
    all: BTreeSet<u32>,
}

impl Files {
    fn content(number: u32) -> Vec<u8> {
        Rng(number.into()).bytes(70_001 + 1000 * number as usize)
    }

    /// Makes one, gives another one another name, and removes one.
    fn change(&mut self, number: u32) {
        let new = path_of(&format!("made-{number}"));
        must(fs::write(&new, Self::content(number)), &new);
        self.all.insert(number);
        let [from, to] = [number, number + 1].map(|number| path_of(&format!("Moved.{number}")));
        if number == 1 {
            must(fs::write(&from, "moved"), &from);
        }
        must(fs::rename(&from, &to), &from);
        if let Some(old) = number.checked_sub(3) {
            if self.all.remove(&old) {
                let old = path_of(&format!("made-{old}"));
                must(fs::remove_file(&old), &old);
            }
        }
    }

    fn look(&self) {
        for number in &self.all {
            let path = path_of(&format!("made-{number}"));
            let is_same = must(fs::read(&path), &path) == Self::content(*number);
            expect(is_same, true, &path);
        }
        let entries = must(fs::read_dir(DIRECTORY), DIRECTORY);
        let names = entries.flatten().map(|entry| entry.file_name());
        let made: BTreeSet<OsString> = names
            .filter(|name| name.to_string_lossy().starts_with("made-"))
            .collect();
        let wanted = self
            .all
            .iter()
            .map(|number| format!("made-{number}").into());
        expect(made, wanted.collect(), "the files that there are");
        let moved = path_of(&format!("Moved.{}", self.last() + 1));
        let has = must(fs::read_to_string(&moved), &moved);
        expect(has.as_str(), "moved", "a file with another name");
    }

    fn last(&self) -> u32 {
        *self.all.last().expect("each kernel makes one")
    }
}

/// What the kernel says of the volume and of who uses it.
fn describe(children: &[Child]) -> Vec<(String, String)> {
    let mut all = Vec::new();
    for child in children {
        for name in ["mountinfo", "maps"] {
            let path = format!("/proc/{}/{name}", child.pid);
            all.push((path.clone(), must(fs::read_to_string(&path), &path)));
        }
        let mut links = vec!["cwd".to_string(), "exe".to_string()];
        let directory = format!("/proc/{}/fd", child.pid);
        for entry in must(fs::read_dir(&directory), &directory) {
            let name = must(entry, "an entry").file_name();
            let name = name.to_string_lossy();
            links.push(format!("fd/{name}"));
            let path = format!("/proc/{}/fdinfo/{name}", child.pid);
            all.push((path.clone(), must(fs::read_to_string(&path), &path)));
        }
        for name in links {
            let path = format!("/proc/{}/{name}", child.pid);
            let link = must(fs::read_link(&path), &path);
            all.push((path.clone(), format!("{link:?} {}", seen(&path))));
        }
    }
    // Those that nobody has open may get another number.
    for path in [VOLUME, "/boot/EFI", DIRECTORY] {
        all.push((path.into(), seen(path)));
    }
    all
}
