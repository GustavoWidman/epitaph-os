//! Has the mounts of a machine and its programs' places in them go on under one
//! kernel after another. Some of the programs are where a name alone does not
//! lead: in a directory that is gone, in a mount that nobody finds any more, or
//! in one below another. Each looks itself whether it is where it was, and the
//! first process looks whether the kernel says the same of all of them and of
//! the mounts, and whether what it mounts goes where it went before.

use std::collections::BTreeSet;
use std::ffi::{c_int, CString, OsString};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::identity::{expect, must};
use cases::idmapped_mounts::{mount_with, owners};
use cases::memory::{Region, MAP_PRIVATE};
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{at, call, text, Sys, CWD, EBUSY, EIO, ENOENT, EOVERFLOW, ESRCH};
use cases::{fail, sys};
use disk::apart::{self, ApartTrees};
use disk::automounts::Automounts;
use disk::next::{self, say, Next};
use disk::stay::{
    self, compare, make, mount, names, unmount, Child, BIND, DETACH, NOATIME, NODEV, NOEXEC,
    NOSUID, RDONLY, REMOUNT, SHARED, SLAVE, UNBINDABLE,
};
use disk::written::PAGE;

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// What the root is on.
const DISK: &str = "/dev/vda1";
/// The size of each of the machine's other disks in sectors, a line each.
const DISKS: &str = "/etc/kexec-disks";
/// This program there, under another name.
const ON_DISK: &str = "/disk/program";
/// This program in memory, where it is removed once it runs.
const IN_MEMORY: &str = "/run/program";
/// Has this program wait where it is.
const WAIT: &str = "wait";

/// Directories in memory and on the disk, and where their files have the owners
/// of a user namespace, in which the first user is 10000.
const MAPPED: [(&str, &str); 2] = [
    ("/run/owned", "/mapped/memory"),
    ("/disk/owned", "/mapped/disk"),
];

const READ_WRITE: u64 = 2;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some(WAIT) => stay::answer(viewed()),
        _ => go_on(),
    }
}

/// Mounts one of each kind, and some that belong together.
fn mount_all() {
    let bare = NOSUID | NODEV | NOEXEC;
    for directory in [
        "/sys", "/run", "/disk", "/copy", "/slave", "/alone", "/wait", "/apart",
    ] {
        make(directory);
    }
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare | RDONLY, "");
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", bare, "");
    make("/dev/pts");
    make("/dev/shm");
    mount_empty(bare);
    let options = "gid=5,mode=620,ptmxmode=666";
    mount("devpts", "/dev/pts", "devpts", NOSUID | NOEXEC, options);
    mount("shm", "/dev/shm", "tmpfs", NOSUID | NODEV, "mode=1777");
    mount(
        "a name\twith\\all",
        "/run",
        "tmpfs",
        NODEV,
        "size=64m,mode=751",
    );
    make("/run/secrets");
    mount("secrets", "/run/secrets", "ramfs", 0, "mode=751");
    mount("none", "/run", "", SHARED, "");
    mount("/run", "/copy", "", BIND, "");
    mount("/run", "/slave", "", BIND, "");
    mount("none", "/slave", "", SLAVE, "");
    mount(DISK, "/disk", "ext4", NOATIME, "");
    // It comes to the copy and to the slave as well.
    make("/run/below");
    mount("below", "/run/below", "tmpfs", 0, "size=1m");
    // A directory of it alone, which is less than the filesystem allows.
    make("/run/some/part");
    make("/alone/part");
    mount("/run/some", "/alone/part", "", BIND, "");
    let flags = BIND | REMOUNT | RDONLY | NOSUID;
    mount("none", "/alone/part", "", flags, "");
    mount("none", "/alone/part", "", UNBINDABLE, "");
    make("/alone/hidden");
    let options = "gid=5,hidepid=invisible";
    mount("proc", "/alone/hidden", "proc", bare, options);
    // One over the other.
    make("/alone/twice");
    for name in ["lower", "upper"] {
        mount(name, "/alone/twice", "tmpfs", 0, "");
        make(&format!("/alone/twice/{name}"));
    }
    // The process that made this namespace is gone before the next kernel.
    let owners = owners();
    for (own, mapped) in MAPPED {
        make(own);
        make(mapped);
        must(File::create(format!("{own}/file")), own);
        mount_with(own, mapped, &owners);
    }
}

/// Mounts those that the kernel makes itself and that have hardly a file.
fn mount_empty(flags: u64) {
    const HUGE: &str = "/dev/hugepages";
    const PIPES: &str = "/var/lib/nfs/rpc_pipefs";
    make(HUGE);
    make(PIPES);
    make("/dev/mqueue");
    for (path, kind, options) in [
        ("/sys/kernel/debug", "debugfs", "mode=711,gid=5"),
        ("/sys/kernel/tracing", "tracefs", ""),
        ("/sys/kernel/config", "configfs", ""),
        ("/sys/fs/fuse/connections", "fusectl", ""),
        ("/sys/firmware/efi/efivars", "efivarfs", "gid=5"),
        ("/sys/fs/pstore", "pstore", ""),
        ("/dev/mqueue", "mqueue", ""),
        (HUGE, "hugetlbfs", "size=64M,mode=1770,nr_inodes=9"),
        (PIPES, "rpc_pipefs", ""),
    ] {
        mount(kind, path, kind, flags, options);
    }
    let file = must(File::create(format!("{HUGE}/file")), HUGE);
    must(file.set_len(2 << 20), HUGE);
}

/// Waits until all disks of the machine have their files. USB finds its own after
/// the kernel has started, and the files that there are are compared later.
fn wait_for_disks() {
    let wanted = must(fs::read_to_string(DISKS), DISKS);
    let is_there = |wanted: &str| {
        names("/sys/block").iter().any(|name| {
            let size = Path::new("/sys/block").join(name).join("size");
            let size = fs::read_to_string(size).unwrap_or_default();
            size.trim() == wanted && Path::new("/dev").join(name).exists()
        })
    };
    let start = Instant::now();
    while !wanted.lines().all(is_there) {
        if start.elapsed() > Duration::from_secs(30) {
            fail("the disks take too long");
        }
        sleep(Duration::from_millis(20));
    }
}

/// What a program sees of where it is.
#[derive(Clone, Debug, PartialEq)]
struct View {
    working: Result<OsString, i32>,
    /// Of `.` and `/`: the mount, the device, the inode and the mode.
    files: [[u64; 5]; 2],
    /// But for those of `/proc`, where processes come and go, and those that
    /// the first process makes under each kernel.
    names: BTreeSet<OsString>,
}

impl View {
    fn now() -> Self {
        let mut path = vec![0u8; PAGE];
        let into = path.as_mut_ptr() as u64;
        let len = call(Sys::getcwd, [into, path.len() as u64]);
        let working = len.map(|len| OsString::from_vec(path[..len as usize - 1].to_vec()));
        let names = match working.as_ref().is_ok_and(|path| path == "/proc") {
            true => BTreeSet::new(),
            false => names("."),
        };
        let is_new = |name: &OsString| {
            let name = name.to_string_lossy();
            ["next", "written"].contains(&&*name) || name.parse::<u32>().is_ok()
        };
        let names = names.into_iter().filter(|name| !is_new(name)).collect();
        Self {
            working,
            files: ["./", "/"].map(|path| file(path, 0)),
            names,
        }
    }
}

/// The mount, the device, the inode and the mode of the file at `path`.
fn file(path: &str, flags: u64) -> [u64; 5] {
    const BASIC_AND_MOUNT: u64 = 0x7ff | 0x1000;
    let mut stat = [0u64; 32];
    let name = text(path);
    let args = [
        CWD,
        at(&name),
        flags,
        BASIC_AND_MOUNT,
        stat.as_mut_ptr() as u64,
    ];
    must(call(Sys::statx, args), path);
    let half = |at: usize| stat[at / 8] >> (at % 8 * 8);
    [
        stat[144 / 8],
        half(136) as u32 as u64,
        half(140) as u32 as u64,
        stat[32 / 8],
        half(28) as u16 as u64,
    ]
}

/// Looks around, and finds each time what was there at first.
fn viewed() -> impl FnMut() {
    let first = View::now();
    move || expect(View::now(), first.clone(), "where a program is")
}

/// A child that goes somewhere, and stays there.
fn child(name: &'static str, go: impl FnOnce()) -> Child {
    Child::new(name, || {
        go();
        viewed()
    })
}

/// One that runs `program`.
fn running(name: &'static str, program: &str, directory: &str) -> Child {
    let pid = sys::spawn(|| {
        enter(directory);
        // The library would unblock the signals.
        let [path, name, wait] = [program, "a name", WAIT].map(text);
        let args = [at(&name), at(&wait), 0];
        let (args, none) = (args.as_ptr() as u64, [0u64]);
        let args = [at(&path), args, none.as_ptr() as u64];
        must(call(Sys::execve, args), program);
        1
    });
    Child { name, pid }.ready()
}

fn enter(directory: &str) {
    must(std::env::set_current_dir(directory), directory);
}

fn install(program: &str) {
    must(fs::copy("/proc/self/exe", program), program);
    must(
        fs::set_permissions(program, Permissions::from_mode(0o755)),
        program,
    );
}

fn children() -> Vec<Child> {
    install(ON_DISK);
    let mut all = vec![
        // Its changes come before others look at the directory.
        with_variables(),
        child("in a directory that is gone", || {
            make("/run/gone/below");
            enter("/run/gone/below");
            must(fs::remove_dir("/run/gone/below"), "removing a directory");
            must(fs::remove_dir("/run/gone"), "removing a directory");
        }),
        child("in a directory of a disk that is gone", || {
            make("/disk/gone");
            enter("/disk/gone");
            must(fs::remove_dir("/disk/gone"), "removing a directory");
        }),
        child("in a mount that nobody finds", || {
            make("/alone/lost");
            mount("lost", "/alone/lost", "tmpfs", 0, "size=128k");
            make("/alone/lost/one/two");
            make("/alone/lost/on");
            mount("proc", "/alone/lost/on", "proc", 0, "");
            enter("/alone/lost/one");
            must(unmount("/alone/lost", DETACH), "detaching a mount");
        }),
        child("in a tree of mounts that a descriptor has", || {
            let tree = apart::copy("/run/some", true);
            must(call(Sys::fchdir, [tree.as_raw_fd() as u64]), "fchdir");
            std::mem::forget(tree);
        }),
        child("in a tree of mounts that nobody has", || {
            let tree = apart::copy("/run/some", false);
            must(call(Sys::fchdir, [tree.as_raw_fd() as u64]), "fchdir");
        }),
        child("in the lower one of two", || {
            must(unmount("/alone/twice", 0), "unmounting the upper one");
            enter("/alone/twice");
            mount("upper", "/alone/twice", "tmpfs", 0, "");
            make("/alone/twice/upper");
        }),
        child("with a root of its own", || {
            must(call(Sys::chroot, [at(&text("/disk"))]), "chroot");
            enter("/libexec");
        }),
        child("out of its own root", || {
            enter("/copy/below");
            must(call(Sys::chroot, [at(&text("/disk"))]), "chroot");
        }),
        child("in a part of a filesystem", || enter("/alone/part")),
        child("in /sys", || enter("/sys/kernel")),
        child("in /proc", || enter("/proc")),
        child("in /dev", || enter("/dev/pts")),
        child("among huge pages", || enter("/dev/hugepages")),
        child("among the variables of the firmware", || {
            enter("/sys/firmware/efi/efivars");
        }),
        running("that is a file on a disk", ON_DISK, "/disk/etc"),
    ];
    install(IN_MEMORY);
    let removed = running("whose file is gone", IN_MEMORY, "/slave/below");
    must(fs::remove_file(IN_MEMORY), IN_MEMORY);
    let gone = removed.pid;
    all.push(removed);
    let place = format!("/proc/{gone}/task");
    all.push(child("in the directory of another", || enter(&place)));
    all.push(where_one_was());
    all.push(with_files());
    all.push(on_its_terminal());
    all
}

/// Is in the directory of a process that has ended.
fn where_one_was() -> Child {
    Child::new("in the directory of one that has ended", || {
        let pid = sys::spawn(|| loop {
            std::thread::park();
        });
        let place = format!("/proc/{pid}");
        enter(&place);
        let directory = must(File::open(&place), &place);
        must(call(Sys::kill, [pid as u64, 9]), "kill");
        sys::wait(pid);
        let view = move || {
            let working = std::env::current_dir();
            let names = fs::read_dir(".").and_then(|mut all| all.next().transpose());
            let lost = [working.map(|_| ()), names.map(|_| ())];
            let lost = lost.map(|it| it.map_err(|why| why.raw_os_error()));
            // It names a process as a pidfd does.
            let args = [directory.as_raw_fd() as u64, 0, 0, 0];
            let signal = call(Sys::pidfd_send_signal, args);
            expect(signal, Err(ESRCH), "a signal for one that has ended");
            (lost, file(".", 0))
        };
        let first = view();
        expect(first.0[1].is_err(), true, "it is gone");
        move || expect(view(), first, "a directory that is gone")
    })
}

const IMMUTABLE: u32 = 0x10;

/// What `ioctl` does with the marks of the file at `path`.
fn marks(path: &str, request: u64, mut marks: u32) -> u32 {
    let file = must(File::open(path), path);
    let args = [file.as_raw_fd() as u64, request, &raw mut marks as u64];
    must(call(Sys::ioctl, args), path);
    marks
}

/// Changes the directory of the firmware's variables and three files there: one
/// gets a mark that nobody may change it, one loses that, and one gets another
/// owner. Every other kernel hands them on without anybody having looked.
fn with_variables() -> Child {
    const GET: u64 = 0x8008_6601;
    const SET: u64 = 0x4008_6602;
    const VARIABLES: &str = "/sys/firmware/efi/efivars";
    let path = |name: OsString| format!("{VARIABLES}/{}", name.display());
    let mut paths: Vec<String> = names(VARIABLES).into_iter().map(path).collect();
    // The firmware of a virtual machine has some of each.
    let mut take = |wanted: Option<u32>| {
        let is_it = |path: &String| wanted.is_none_or(|wanted| marks(path, GET, 0) == wanted);
        let at = paths.iter().position(is_it);
        paths.swap_remove(at.unwrap_or_else(|| fail("too few variables")))
    };
    let [open, closed, other] = [Some(0), Some(IMMUTABLE), None].map(&mut take);
    let last = marks(&other, GET, 0);
    marks(&closed, SET, 0);
    marks(&other, SET, 0);
    for (path, mode) in [(&open[..], 0o600), (VARIABLES, 0o711)] {
        must(
            fs::set_permissions(path, Permissions::from_mode(mode)),
            path,
        );
    }
    must(
        std::os::unix::fs::chown(&other, Some(7), Some(8)),
        "another owner",
    );
    // Nobody may change them from there on.
    marks(&open, SET, IMMUTABLE);
    marks(&other, SET, last);
    Child::new("with files of variables", move || {
        let mut kernels = 0;
        move || {
            kernels += 1;
            if kernels % 2 == 1 {
                return;
            }
            let of = |path: &str| {
                let found = must(fs::metadata(path), path);
                (found.mode() & 0o7777, found.uid(), found.gid())
            };
            expect(of(VARIABLES), (0o711, 0, 5), "the directory");
            for (path, own, wanted) in [
                (&open, (0o600, 0, 5), IMMUTABLE),
                (&closed, (0o644, 0, 5), 0),
                (&other, (0o644, 7, 8), last),
            ] {
                expect((of(path), marks(path, GET, 0)), (own, wanted), path);
            }
        }
    })
}

/// Maps files, and looks at one more page of each under each kernel.
fn with_files() -> Child {
    const PAGES: usize = 3 * KERNELS as usize;
    let mapped = |path: &str| {
        let bytes: Vec<u8> = (0..PAGES * PAGE).map(|at| (at / PAGE) as u8 + 1).collect();
        must(fs::write(path, bytes), path);
        must(call(Sys::sync, [0; 0]), "sync");
        let file = must(File::open(path), path);
        let pages = Region::map(PAGES, 3, MAP_PRIVATE, file.as_raw_fd());
        must(pages.map_err(|why| why.to_string()), "mmap")
    };
    Child::new("that maps files", || {
        make("/disk/written");
        let paths = ["/run/mapped", "/disk/written/mapped", "/disk/written/gone"];
        let all = paths.map(mapped);
        must(fs::remove_file(paths[2]), paths[2]);
        must(fs::rename(paths[0], "/run/moved"), "renaming a file");
        let mut look = viewed();
        let mut looked = 0;
        move || {
            look();
            for pages in &all {
                for page in 0..PAGES {
                    let is_seen = page < looked * 2;
                    if page > looked * 2 + 1 {
                        break;
                    }
                    let own = page as u8 + 1;
                    let wanted = if is_seen && page % 2 == 1 { 0xaa } else { own };
                    expect(pages.get(page), wanted, "a page of a file");
                    if page % 2 == 1 {
                        pages.set(page, 0xaa);
                    }
                }
            }
            looked += 1;
        }
    })
}

/// Has its terminal open under three more names, one of them a node that it
/// made.
fn on_its_terminal() -> Child {
    const OWN: &str = "/alone/console";
    const CHARACTER: u64 = 0o020_600;
    const CONSOLE: u64 = 5 << 8 | 1;
    let path = text(OWN);
    must(
        call(Sys::mknodat, [CWD, at(&path), CHARACTER, CONSOLE]),
        OWN,
    );
    Child::new("with a terminal", || {
        let names = ["/dev/tty", "/dev/console", OWN];
        let open = names.map(|name| (must(pty::open(name, READ_WRITE), name), name));
        let mut look = viewed();
        move || {
            look();
            for (fd, name) in open {
                let path = fs::read_link(format!("/proc/self/fd/{fd}"));
                expect(must(path, name).to_str(), Some(name), "a name");
                must(pty::write(fd, b""), name);
                expect(pty::size(fd), pty::size(0), "the size of the terminal");
            }
        }
    })
}

/// What the kernel says of `children`, of the mounts and of the devices.
fn describe(children: &[Child]) -> Vec<(String, String)> {
    let mut all = Vec::new();
    let pids = [1]
        .into_iter()
        .chain(children.iter().map(|child| child.pid));
    for pid in pids {
        for name in ["mountinfo", "mounts", "maps"] {
            let path = format!("/proc/{pid}/{name}");
            let text = must(fs::read(&path), &path);
            let mut text = String::from_utf8_lossy(&text).into_owned();
            if (pid, name) == (1, "maps") {
                // This process takes memory while it looks.
                let is_file = |line: &&str| line.contains(" /");
                text = text.lines().filter(is_file).collect::<Vec<_>>().join("\n");
            }
            all.push((path, text));
        }
        for name in ["cwd", "root", "exe", "fd/0"] {
            let path = format!("/proc/{pid}/{name}");
            let link = must(fs::read_link(&path), &path);
            let to = must(fs::metadata(&path), &path);
            let to = format!("{link:?} {:x} {} {:o}", to.dev(), to.ino(), to.mode());
            all.push((path, to));
        }
    }
    for (_, path) in devices() {
        all.push((path.clone(), format!("{:?}", file(&path, 0))));
        all.push((path.clone(), room(&path)));
    }
    let is_new = |name: &OsString| name == "pts" || name == "mqueue";
    // The roots of those are made anew.
    for name in names("/dev").into_iter().filter(|name| !is_new(name)) {
        let path = Path::new("/dev").join(name);
        let of = must(fs::symlink_metadata(&path), "a device");
        let what = format!(
            "ino {} mode {:o} device {:x} owner {}:{} changed {}.{}",
            of.ino(),
            of.mode(),
            of.rdev(),
            of.uid(),
            of.gid(),
            of.ctime(),
            of.ctime_nsec()
        );
        all.push((path.display().to_string(), what));
    }
    all
}

/// The device number of each mount, and where it is.
fn devices() -> Vec<(String, String)> {
    let mountinfo = must(fs::read_to_string("/proc/self/mountinfo"), "mountinfo");
    let of = |line: &str| {
        let mut fields = line.split(' ').skip(2);
        let device = fields.next().expect("a device number").to_string();
        let path = fields.nth(1).expect("a mount point");
        (device, path.replace("\\040", " "))
    };
    mountinfo.lines().map(of).collect()
}

/// What `statfs` says of a filesystem but for what is free, which changes with
/// the memory of the machine.
fn room(path: &str) -> String {
    let mut stat = [0u64; 32];
    let name = must(CString::new(path), "a path");
    let args = [at(&name), stat.as_mut_ptr() as u64];
    must(call(Sys::statfs, args), path);
    let [kind, block, blocks, _, _, files, _, id, len, fragment, flags, ..] = stat;
    format!(
        "{:?}",
        [kind, block, blocks, files, id, len, fragment, flags]
    )
}

fn id_of(path: &str) -> u64 {
    file(path, 0)[0]
}

/// Files under names of the last kernel are there, and mounts go on to where
/// they are shared. Returns the highest number of a mount.
fn use_mounts(number: u32, last: u64) -> u64 {
    let read = |path: String| {
        let mut data = String::new();
        let file = File::open(&path).and_then(|mut file| file.read_to_string(&mut data));
        must(file, &path);
        data
    };
    for directory in [
        "/run",
        "/disk/written",
        "/dev/shm",
        "/run/below",
        "/run/secrets",
    ] {
        for older in 1..number {
            let own = format!("under {older}");
            expect(
                read(format!("{directory}/{older}")),
                own,
                "an older kernel's file",
            );
        }
        let path = format!("{directory}/{number}");
        must(fs::write(&path, format!("under {number}")), &path);
    }
    expect(names("/copy"), names("/run"), "a copy");
    let read_only = fs::write("/alone/part/new", "");
    expect(
        read_only.err().and_then(|why| why.raw_os_error()),
        Some(30),
        "a mount that is only for reading",
    );
    let full = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open("/run/below/full");
    let wrote = must(full, "a file").write_all(&vec![1; 2 << 20]);
    expect(
        wrote.err().and_then(|why| why.raw_os_error()),
        Some(28),
        "a filesystem that is full",
    );
    must(fs::remove_file("/run/below/full"), "a file");

    let new = format!("/run/new {number}");
    make(&new);
    mount("new", &new, "tmpfs", 0, "");
    let ids = ["run", "copy", "slave"].map(|tree| id_of(&format!("/{tree}/new {number}")));
    for id in ids {
        expect(id > last, true, "a mount has a number that no other had");
    }
    let [_, major, minor, ..] = file(&new, 0);
    let own = format!("{major}:{minor}");
    for (device, path) in devices() {
        let is_new = path.ends_with(&format!("/new {number}"));
        expect(
            device == own,
            is_new,
            "a filesystem has a device number alone",
        );
    }
    let others = ["copy", "slave"].map(|tree| format!("/{tree}/new {number}"));
    expect(others.iter().all(|path| names(path).is_empty()), true, "it");
    // What is mounted in the slave stays there.
    let only = format!("/slave/only {number}");
    make(&only);
    mount("only", &only, "tmpfs", 0, "");
    let outside = [
        id_of(&format!("/run/only {number}")),
        id_of(&format!("/copy/only {number}")),
    ];
    expect(outside, [id_of("/run"), id_of("/copy")], "out of the slave");
    if number.is_multiple_of(2) {
        must(unmount(&new, 0), "unmounting");
        expect(id_of(&others[1]), id_of("/slave"), "it goes there as well");
    }
    expect(unmount("/disk", 0), Err(EBUSY), "a disk that is in use");
    let written = OpenOptions::new().write(true).open(ON_DISK);
    let why = written.err().and_then(|why| why.raw_os_error());
    expect(why, Some(26), "writing to a program that runs");
    id_of(&only).max(ids[2])
}

/// The mounts with other owners show and take the same ones as before, of whom
/// each kernel sees another.
fn use_owners(number: u32) {
    for (own, mapped) in MAPPED {
        let [own, mapped] = [own, mapped].map(|directory| format!("{directory}/file"));
        let owner = |path: &str| must(fs::metadata(path), path).uid();
        expect(owner(&mapped), 10_000 + number - 1, "an owner there");
        must(chown(&mapped, Some(10_000 + number), None), &mapped);
        expect(owner(&own), number, "the owner that the file has");
        let nobody = chown(&mapped, Some(number), None);
        let why = nobody.err().and_then(|why| why.raw_os_error());
        expect(why, Some(EOVERFLOW), "an owner who is nobody there");
    }
}

/// A file of the terminal is over once somebody hangs the terminal up, and
/// those of the console go on.
fn hang_up(terminal: c_int) {
    must(call(Sys::vhangup, [0; 1]), "vhangup");
    expect(
        pty::write(terminal, b"x"),
        Err(EIO),
        "a file of the terminal",
    );
    must(pty::write(0, b"\n"), "a file of the console");
}

fn go_on() -> ! {
    let next = Next::on_disk();
    must(pty::set(0, TIOCSCTTY, 0), "TIOCSCTTY");
    stay::begin();
    mount_all();
    wait_for_disks();
    let terminal = must(pty::open("/dev/tty", READ_WRITE), "/dev/tty");
    let children = children();
    let mut automounts = Automounts::mount();
    let mut trees = ApartTrees::make(MAPPED[1].0);
    let mut last = 0;
    for number in 1..=KERNELS {
        next.load(number);
        let waiting = automounts.visit(number);
        let all = || [describe(&children), trees.describe()].concat();
        let before = all();
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before, &all());
        children.iter().for_each(Child::look);
        automounts.answer(waiting);
        last = use_mounts(number, last);
        use_owners(number);
        trees.use_them(number);
        say(&format!("the mounts go on under kernel {number}"));
    }
    drop(automounts);
    trees.end();
    children.into_iter().for_each(Child::end);
    hang_up(terminal);
    let left = MAPPED.map(|(_, mapped)| mapped);
    let left = left
        .into_iter()
        .chain(["/slave", "/copy", "/run", "/disk", "/alone/part"]);
    // Nobody uses it any more, whichever kernel made the ones that did.
    for path in left {
        let flags = if path == "/disk" { 0 } else { DETACH };
        must(unmount(path, flags), path);
    }
    expect(
        fs::metadata("/disk/libexec")
            .err()
            .and_then(|why| why.raw_os_error()),
        Some(ENOENT),
        "a disk that is gone",
    );
    mount(DISK, "/disk", "ext4", 0, "");
    for directory in ["/disk/written", "/disk/owned"] {
        must(fs::remove_dir_all(directory), "removing files");
    }
    must(fs::remove_file(ON_DISK), "removing a program");
    must(unmount("/disk", 0), "unmounting again");
    // The disk is at rest then, and is looked at once the machine is off.
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("the mounts went on under {KERNELS} kernels"));
    loop {
        sleep(Duration::from_secs(1000));
    }
}
