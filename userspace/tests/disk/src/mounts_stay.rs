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
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use cases::fail;
use cases::identity::{expect, must};
use cases::memory::{Region, MAP_PRIVATE};
use cases::pty::{self, TIOCSCTTY};
use cases::raw::{at, call, text, Sys, CWD, EBUSY, EIO, ENOENT};
use cases::sys::{self, Pid, SIGUSR1, SIGUSR2};
use disk::next::{self, say, Next};
use disk::written::PAGE;

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// What the root is on.
const DISK: &str = "/dev/vda1";
/// This program there, under another name.
const ON_DISK: &str = "/disk/program";
/// This program in memory, where it is removed once it runs.
const IN_MEMORY: &str = "/run/program";
/// Has this program wait where it is.
const WAIT: &str = "wait";

const RDONLY: u64 = 1;
const NOSUID: u64 = 1 << 1;
const NODEV: u64 = 1 << 2;
const NOEXEC: u64 = 1 << 3;
const REMOUNT: u64 = 1 << 5;
const NOATIME: u64 = 1 << 10;
const BIND: u64 = 1 << 12;
const UNBINDABLE: u64 = 1 << 17;
const SLAVE: u64 = 1 << 19;
const SHARED: u64 = 1 << 20;
const DETACH: u64 = 2;
const READ_WRITE: u64 = 2;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some(WAIT) => stay(None),
        _ => go_on(),
    }
}

fn mount(source: &str, target: &str, kind: &str, flags: u64, options: &str) {
    let [from, to, kind, options] = [source, target, kind, options].map(text);
    let args = [at(&from), at(&to), at(&kind), flags, at(&options)];
    must(call(Sys::mount, args), &format!("mounting {target}"));
}

fn unmount(target: &str, flags: u64) -> Result<u64, i32> {
    call(Sys::umount2, [at(&text(target)), flags])
}

fn make(directory: &str) {
    must(fs::create_dir_all(directory), directory);
}

/// Mounts one of each kind, and some that belong together.
fn mount_all() {
    let bare = NOSUID | NODEV | NOEXEC;
    for directory in ["/sys", "/run", "/disk", "/copy", "/slave", "/alone"] {
        make(directory);
    }
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("sysfs", "/sys", "sysfs", bare | RDONLY, "");
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", bare, "");
    make("/dev/pts");
    make("/dev/shm");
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

fn names(directory: &str) -> BTreeSet<OsString> {
    let entries = must(fs::read_dir(directory), directory);
    entries
        .map(|entry| must(entry, "an entry").file_name())
        .collect()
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

/// Waits where the caller is. Looks around whenever the first process asks, and
/// tells it that nothing has changed.
fn stay(mut also: Option<&mut dyn FnMut()>) -> ! {
    let asks = 1u64 << (SIGUSR1 - 1);
    let first = View::now();
    loop {
        // It has blocked the signal since before it began.
        match call(Sys::rt_sigtimedwait, [&raw const asks as u64, 0, 0, 8]) {
            Ok(_) => {}
            Err(sys::EINTR) => continue,
            other => fail(format!("waiting for a question: {other:?}")),
        }
        expect(View::now(), first.clone(), "where a program is");
        if let Some(also) = &mut also {
            also();
        }
        must(call(Sys::kill, [1, SIGUSR2 as u64]), "an answer");
    }
}

fn enter(directory: &str) {
    must(std::env::set_current_dir(directory), directory);
}

struct Child {
    name: &'static str,
    pid: Pid,
}

impl Child {
    /// One that goes somewhere, and stays there.
    fn new(name: &'static str, go: impl FnOnce()) -> Self {
        let pid = sys::spawn(|| {
            go();
            stay(None)
        });
        Self { name, pid }.ready()
    }

    /// One that runs `program`.
    fn of(name: &'static str, program: &str, directory: &str) -> Self {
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
        Self { name, pid }.ready()
    }

    /// Once it has seen what there is.
    fn ready(self) -> Self {
        self.look();
        self
    }

    /// Has it look around.
    fn look(&self) {
        must(call(Sys::kill, [self.pid as u64, SIGUSR1 as u64]), "kill");
        let answers = 1u64 << (SIGUSR2 - 1);
        let mut info = [0u32; 32];
        let time = [10u64, 0];
        let args = [
            &raw const answers as u64,
            info.as_mut_ptr() as u64,
            time.as_ptr() as u64,
            8,
        ];
        match call(Sys::rt_sigtimedwait, args) {
            Ok(_) => expect(info[4], self.pid as u32, "who answers"),
            Err(why) => fail(format!("the one {} does not answer: {why}", self.name)),
        }
    }

    fn end(self) {
        must(call(Sys::kill, [self.pid as u64, 9]), "kill");
        expect(sys::term_signal(sys::wait(self.pid)), Some(9), self.name);
    }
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
        Child::new("in a directory that is gone", || {
            make("/run/gone/below");
            enter("/run/gone/below");
            must(fs::remove_dir("/run/gone/below"), "removing a directory");
            must(fs::remove_dir("/run/gone"), "removing a directory");
        }),
        Child::new("in a directory of a disk that is gone", || {
            make("/disk/gone");
            enter("/disk/gone");
            must(fs::remove_dir("/disk/gone"), "removing a directory");
        }),
        Child::new("in a mount that nobody finds", || {
            make("/alone/lost");
            mount("lost", "/alone/lost", "tmpfs", 0, "size=128k");
            make("/alone/lost/one/two");
            make("/alone/lost/on");
            mount("proc", "/alone/lost/on", "proc", 0, "");
            enter("/alone/lost/one");
            must(unmount("/alone/lost", DETACH), "detaching a mount");
        }),
        Child::new("in the lower one of two", || {
            must(unmount("/alone/twice", 0), "unmounting the upper one");
            enter("/alone/twice");
            mount("upper", "/alone/twice", "tmpfs", 0, "");
            make("/alone/twice/upper");
        }),
        Child::new("with a root of its own", || {
            must(call(Sys::chroot, [at(&text("/disk"))]), "chroot");
            enter("/libexec");
        }),
        Child::new("out of its own root", || {
            enter("/copy/below");
            must(call(Sys::chroot, [at(&text("/disk"))]), "chroot");
        }),
        Child::new("in a part of a filesystem", || enter("/alone/part")),
        Child::new("in /sys", || enter("/sys/kernel")),
        Child::new("in /proc", || enter("/proc")),
        Child::new("in /dev", || enter("/dev/pts")),
        Child::of("that is a file on a disk", ON_DISK, "/disk/etc"),
    ];
    install(IN_MEMORY);
    let removed = Child::of("whose file is gone", IN_MEMORY, "/slave/below");
    must(fs::remove_file(IN_MEMORY), IN_MEMORY);
    let gone = removed.pid;
    all.push(removed);
    let place = format!("/proc/{gone}/task");
    all.push(Child::new("in the directory of another", || enter(&place)));
    all.push(with_files());
    all.push(on_its_terminal());
    all
}

/// Maps files, and looks at one more page of each under each kernel.
fn with_files() -> Child {
    const PAGES: usize = 3 * KERNELS as usize;
    const NAME: &str = "that maps files";
    let mapped = |path: &str| {
        let bytes: Vec<u8> = (0..PAGES * PAGE).map(|at| (at / PAGE) as u8 + 1).collect();
        must(fs::write(path, bytes), path);
        must(call(Sys::sync, [0; 0]), "sync");
        let file = must(File::open(path), path);
        let pages = Region::map(
            PAGES,
            3,
            MAP_PRIVATE,
            std::os::fd::AsRawFd::as_raw_fd(&file),
        );
        must(pages.map_err(|why| why.to_string()), "mmap")
    };
    let pid = sys::spawn(|| {
        make("/disk/written");
        let paths = ["/run/mapped", "/disk/written/mapped", "/disk/written/gone"];
        let all = paths.map(mapped);
        must(fs::remove_file(paths[2]), paths[2]);
        must(fs::rename(paths[0], "/run/moved"), "renaming a file");
        let mut looked = 0;
        stay(Some(&mut || {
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
        }))
    });
    Child { name: NAME, pid }.ready()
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
    let pid = sys::spawn(|| {
        let names = ["/dev/tty", "/dev/console", OWN];
        let open = names.map(|name| (must(pty::open(name, READ_WRITE), name), name));
        stay(Some(&mut || {
            for (fd, name) in open {
                let path = fs::read_link(format!("/proc/self/fd/{fd}"));
                expect(must(path, name).to_str(), Some(name), "a name");
                must(pty::write(fd, b""), name);
                expect(pty::size(fd), pty::size(0), "the size of the terminal");
            }
        }))
    });
    let name = "with a terminal";
    Child { name, pid }.ready()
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
    // The root of `devpts` is made anew.
    for name in names("/dev").into_iter().filter(|name| name != "pts") {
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

/// Names all that differs before it fails, as each try takes long.
fn compare(before: &[(String, String)], after: &[(String, String)]) {
    let paths = |all: &[(String, String)]| -> Vec<String> {
        all.iter().map(|(path, _)| path.clone()).collect()
    };
    expect(paths(after), paths(before), "the files that there are");
    let mut is_same = true;
    for ((path, before), (_, after)) in before.iter().zip(after) {
        let lines = before.lines().count().max(after.lines().count());
        let line = |text: &str, at| text.lines().nth(at).map(str::to_string);
        for at in 0..lines {
            let (before, after) = (line(before, at), line(after, at));
            if before != after {
                say(&format!("{path} has {after:?} and not {before:?}"));
                is_same = false;
            }
        }
    }
    if !is_same {
        fail("the kernel says something else");
    }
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
    for directory in ["/run", "/disk/written", "/dev/shm", "/run/below"] {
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
    let set = 1u64 << (SIGUSR1 - 1) | 1 << (SIGUSR2 - 1);
    let block = [0, &raw const set as u64, 0, 8];
    must(call(Sys::rt_sigprocmask, block), "the mask");
    mount_all();
    let terminal = must(pty::open("/dev/tty", READ_WRITE), "/dev/tty");
    let children = children();
    let mut last = 0;
    for number in 1..=KERNELS {
        next.load(number);
        let before = describe(&children);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before, &describe(&children));
        children.iter().for_each(Child::look);
        last = use_mounts(number, last);
        say(&format!("the mounts go on under kernel {number}"));
    }
    children.into_iter().for_each(Child::end);
    hang_up(terminal);
    let left = ["/slave", "/copy", "/run", "/disk", "/alone/part"];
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
    must(fs::remove_dir_all("/disk/written"), "removing files");
    must(fs::remove_file(ON_DISK), "removing a program");
    must(unmount("/disk", 0), "unmounting again");
    // The disk is at rest then, and is looked at once the machine is off.
    mount("none", "/", "", REMOUNT | RDONLY, "");
    say(&format!("the mounts went on under {KERNELS} kernels"));
    loop {
        std::thread::sleep(Duration::from_secs(1000));
    }
}
