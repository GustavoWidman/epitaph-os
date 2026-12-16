// standalone: Declares clock_gettime with different Rust types from other tests.
//! UTS, IPC, cgroup and time namespaces, and how the files of
//! `/proc/<pid>/ns` keep any of them.

use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;

use cases::groups::{spawn_in, Group};
use cases::identity::{become_user, expect, isolated};
use cases::namespaces::*;
use cases::raw::*;
use cases::sys;

const HERE: &str = "/tmp/other_namespaces";
const CLONE_SYSVSEM: u64 = 0x4_0000;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SIGHAND: u64 = 0x800;
const NS_GET_USERNS: u64 = 0xb701;
const NS_GET_PARENT: u64 = 0xb702;
const NS_GET_NSTYPE: u64 = 0xb703;
const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_BOOTTIME: u64 = 7;
const TIMER_ABSTIME: u64 = 1;

fn spawn(body: impl FnOnce()) -> i32 {
    sys::spawn(|| {
        body();
        0
    })
}

/// The name of the host that `uname` says.
fn host() -> String {
    let mut name = [[0u8; 65]; 6];
    must(call(Sys::uname, [name.as_mut_ptr() as u64]), "uname");
    let len = name[1].iter().position(|&byte| byte == 0).unwrap_or(65);
    String::from_utf8_lossy(&name[1][..len]).into_owned()
}

fn set_host(name: &str) -> Result<u64, i32> {
    call(Sys::sethostname, [name.as_ptr() as u64, name.len() as u64])
}

fn names() {
    let before = host();
    isolated(|| {
        let outer = fs::File::open("/proc/self/ns/uts").expect("the namespace");
        must(unshare(CLONE_NEWUTS), "unshare");
        expect(host(), before.clone(), "the name it starts with");
        must(set_host("inner"), "sethostname");
        expect(&*host(), "inner", "the name in here");
        let file = fs::read_to_string("/proc/sys/kernel/hostname");
        expect(file.ok().as_deref(), Some("inner\n"), "the file");
        must(fs::write("/proc/sys/kernel/domainname", "lost"), "a name");
        must(
            call(Sys::setns, [outer.as_raw_fd() as u64, CLONE_NEWUTS]),
            "setns",
        );
        expect(host(), before.clone(), "the name outside");
        let wrong = call(Sys::setns, [outer.as_raw_fd() as u64, CLONE_NEWIPC]);
        expect(wrong, Err(EINVAL), "another kind");
    });
    expect(host(), before, "the name after");
    isolated(|| {
        become_user(1000, 100, &[]);
        must(call(Sys::prctl, [4, 1]), "dumpable");
        expect(unshare(CLONE_NEWUTS), Err(EPERM), "one by a user");
        must(unshare(CLONE_NEWUSER), "a user namespace");
        expect(set_host("no"), Err(EPERM), "the name of the host's");
        let outer = enter("/proc/self/ns/uts", CLONE_NEWUTS);
        expect(outer, Err(EPERM), "the host's");
        must(unshare(CLONE_NEWUTS), "unshare");
        must(set_host("mine"), "the own name");
        expect(&*host(), "mine", "the name in here");
    });
}

/// The kinds there are and what their files say.
fn links() {
    isolated(|| {
        let kinds = [
            ("cgroup", CLONE_NEWCGROUP),
            ("ipc", CLONE_NEWIPC),
            ("mnt", CLONE_NEWNS),
            ("time_for_children", CLONE_NEWTIME),
            ("uts", CLONE_NEWUTS),
        ];
        let before = kinds.map(|(name, _)| namespace("self", name));
        must(unshare(CLONE_NEWIPC | CLONE_SYSVSEM), "unshare of both");
        for ((name, kind), before) in kinds.into_iter().zip(before) {
            must(unshare(kind), name);
            let link = namespace("self", name);
            expect(link == before, false, name);
            expect(namespace("self", name), link.clone(), "the same again");
            let file = fs::File::open(format!("/proc/self/ns/{name}")).expect("a file");
            let fd = file.as_raw_fd() as u64;
            expect(call(Sys::ioctl, [fd, NS_GET_NSTYPE]), Ok(kind), name);
            expect(
                call(Sys::ioctl, [fd, NS_GET_PARENT]),
                Err(EINVAL),
                "a parent",
            );
            let owner = must(call(Sys::ioctl, [fd, NS_GET_USERNS]), "its owner");
            let owner = fs::read_link(format!("/proc/self/fd/{owner}")).expect("a link");
            let own = namespace("self", "user");
            expect(owner.to_string_lossy().into_owned(), own, "its owner");
            let inode = std::os::unix::fs::MetadataExt::ino(&file.metadata().expect("a stat"));
            expect(link.contains(&format!(":[{inode}]")), true, "its number");
        }
        let both = [17 | CLONE_NEWIPC | CLONE_SYSVSEM];
        expect(call(Sys::clone, both), Err(EINVAL), "a shared undo list");
    });
}

/// A namespace lasts while its file is mounted somewhere.
fn kept() {
    let place = format!("{HERE}/uts");
    must(fs::write(&place, ""), "a file");
    isolated(|| {
        must(unshare(CLONE_NEWUTS), "unshare");
        must(set_host("kept"), "sethostname");
        must(mount("/proc/self/ns/uts", &place, "", MS_BIND), "a mount");
    });
    isolated(|| {
        must(enter(&place, 0), "setns");
        expect(&*host(), "kept", "the name");
        let part = mount_at(&place).expect("the mount").part;
        expect(part, namespace("self", "uts"), "what is mounted");
    });
    must(umount(&place, 0), "umount");
}

/// Sets the options of the host's cgroup2.
fn remount(options: &str) {
    let (none, root, options) = (text("none"), text(&Group::root().at("")), text(options));
    let args = [at(&none), at(&root), 0, MS_REMOUNT, at(&options)];
    must(call(Sys::mount, args), "options");
}

fn control_groups() {
    let root = Group::root();
    let outside = root.below("outside_namespace");
    let top = root.below("cgroup_namespace");
    let below = top.below("below");
    let (here, there) = turns();
    let inner = format!("{HERE}/groups");
    must(fs::create_dir_all(&inner), "mkdir");
    remount("nsdelegate");
    let child = spawn_in(&top, || {
        must(unshare(CLONE_NEWCGROUP | CLONE_NEWNS), "unshare");
        must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
        expect(&*get("self", "cgroup"), "0::/\n", "its group");
        expect(&*get("1", "cgroup"), "0::/..\n", "one above");
        let shown = mount_at(&root.at("")).expect("the hierarchy");
        expect(&*shown.part, "/..", "the host's mount in here");
        must(mount("none", &inner, "cgroup2", 0), "a mount");
        let found = fs::metadata(format!("{inner}/below"));
        expect(found.is_ok(), true, "a group below");
        let write = |file: &str, text: &str| {
            let file = fs::OpenOptions::new()
                .write(true)
                .open(format!("{inner}/{file}"));
            let done = file.and_then(|mut file| file.write_all(text.as_bytes()));
            done.map_err(|err| err.raw_os_error().unwrap_or(0))
        };
        let part = mount_at(&inner).expect("the mount").part;
        expect(&*part, "/", "what it shows");
        // What limits the namespace is not for its members.
        expect(
            write("cgroup.freeze", "0"),
            Err(EPERM),
            "a setting of its root",
        );
        expect(outside.write("cgroup.procs", 0), Err(ENOENT), "a way out");
        must(write("below/cgroup.freeze", "0"), "a setting below");
        must(write("below/cgroup.procs", "0"), "a move down");
        expect(&*get("self", "cgroup"), "0::/below\n", "its group");
        there.pass();
        0
    });
    here.take();
    let line = get(&child.to_string(), "cgroup");
    expect(line, below.line(), "its group outside");
    here.give();
    expect(sys::wait(child), 0, "how it ended");
    remount("");
}

/// What `clock` says to a system call, in seconds.
fn clock(id: u64) -> i64 {
    let mut time = [0i64; 2];
    must(
        call(Sys::clock_gettime, [id, time.as_mut_ptr() as u64]),
        "a clock",
    );
    time[0]
}

/// The same from the C library, which asks the vDSO.
fn quick_clock(id: u64) -> i64 {
    extern "C" {
        fn clock_gettime(id: i32, time: *mut [i64; 2]) -> i32;
    }
    let mut time = [0i64; 2];
    // SAFETY: `time` has room for a timespec.
    expect(unsafe { clock_gettime(id as i32, &mut time) }, 0, "a clock");
    time[0]
}

fn clocks() {
    const DAY: i64 = 86_400;
    isolated(|| {
        let (start, boot) = (clock(CLOCK_MONOTONIC), clock(CLOCK_BOOTTIME));
        let near = |got: i64, want: i64, what: &str| {
            expect((want..want + 5).contains(&got), true, what);
        };
        must(unshare(CLONE_NEWTIME), "unshare");
        near(clock(CLOCK_MONOTONIC), start, "the clock of who made one");
        let own = fs::read_link("/proc/self/ns/time").expect("a link");
        expect(
            own.to_string_lossy() == namespace("self", "time_for_children"),
            false,
            "two",
        );
        expect(
            &*get("self", "timens_offsets"),
            "monotonic 0 0\nboottime 0 0\n",
            "offsets",
        );
        for (wrong, error) in [
            ("tai 1 0", EINVAL),
            ("monotonic 1", EINVAL),
            ("monotonic 1 1000000000", EINVAL),
            ("monotonic -99999 0", ERANGE),
            ("boottime 9223372037 0", ERANGE),
        ] {
            expect(put("self", "timens_offsets", wrong), Err(error), wrong);
        }
        let offsets = format!("monotonic {DAY} 0\nboottime {} 5", 2 * DAY);
        must(put("self", "timens_offsets", &offsets), "offsets");
        let shown = format!("monotonic {DAY} 0\nboottime {} 5\n", 2 * DAY);
        expect(get("self", "timens_offsets"), shown, "the offsets");
        let wall = clock(CLOCK_REALTIME);
        let child = spawn(|| {
            near(clock(CLOCK_MONOTONIC), start + DAY, "the monotonic clock");
            near(
                quick_clock(CLOCK_MONOTONIC),
                start + DAY,
                "and from the vDSO",
            );
            near(clock(CLOCK_BOOTTIME), boot + 2 * DAY, "the boottime clock");
            near(
                quick_clock(CLOCK_BOOTTIME),
                boot + 2 * DAY,
                "and from the vDSO",
            );
            near(quick_clock(CLOCK_REALTIME), wall, "the time of day");
            let uptime = fs::read_to_string("/proc/uptime").expect("the uptime");
            let uptime: f64 = uptime
                .split(' ')
                .next()
                .and_then(|one| one.parse().ok())
                .unwrap_or(0.0);
            near(uptime as i64, boot + 2 * DAY, "the uptime");

            // A time on the clock in here that is over is over.
            let past = [start + DAY - 1, 0];
            let sleep = [CLOCK_MONOTONIC, TIMER_ABSTIME, past.as_ptr() as u64, 0];
            expect(call(Sys::clock_nanosleep, sleep), Ok(0), "a sleep");
            near(clock(CLOCK_MONOTONIC), start + DAY, "no time later");
            let timer = must(call(Sys::timerfd_create, [CLOCK_BOOTTIME, 0]), "a timer");
            let setting = [0, 0, boot + 2 * DAY + 1000, 0];
            let mut left = [0i64; 4];
            let set = [timer, 1, setting.as_ptr() as u64, 0];
            must(call(Sys::timerfd_settime, set), "a time");
            must(
                call(Sys::timerfd_gettime, [timer, left.as_mut_ptr() as u64]),
                "what is left",
            );
            expect((990..=1000).contains(&left[2]), true, "what is left");
        });
        expect(sys::wait(child), 0, "how the child ended");
        expect(
            put("self", "timens_offsets", "monotonic 1 0"),
            Err(EACCES),
            "too late",
        );
        near(
            quick_clock(CLOCK_MONOTONIC),
            start,
            "the clock outside after",
        );
        must(
            enter("/proc/self/ns/time_for_children", CLONE_NEWTIME),
            "setns",
        );
        near(
            quick_clock(CLOCK_MONOTONIC),
            start + DAY,
            "the clock inside",
        );
        must(enter("/proc/1/ns/time", 0), "the way back");
        near(
            quick_clock(CLOCK_MONOTONIC),
            start,
            "the clock outside again",
        );
    });
    let thread = [
        CLONE_THREAD | CLONE_SIGHAND | CLONE_VM | CLONE_NEWUTS,
        0,
        0,
        0,
        0,
    ];
    isolated(|| {
        become_user(1000, 100, &[]);
        expect(call(Sys::clone, thread), Err(EPERM), "a thread's own");
    });
}

fn pidfd_namespaces() {
    use cases::supervise::close;
    let pidfd = must(
        cases::supervise::pidfd_open(std::process::id() as i32, 0),
        "pidfd_open",
    );
    let open = |request, arg| call(Sys::ioctl, [pidfd as u64, request, arg]);
    expect(open(0xff01, 1), Err(EINVAL), "a nonzero namespace argument");
    for (i, name) in [
        "cgroup",
        "ipc",
        "mnt",
        "net",
        "pid",
        "pid_for_children",
        "time",
        "time_for_children",
        "user",
        "uts",
    ]
    .iter()
    .enumerate()
    {
        let fd = must(open(0xff01 + i as u64, 0), name);
        let link = must(fs::read_link(format!("/proc/self/fd/{fd}")), name);
        assert_eq!(
            link,
            must(fs::read_link(format!("/proc/self/ns/{name}")), name)
        );
        expect(call(Sys::fcntl, [fd, 1, 0]), Ok(1), "close on exec");
        close(fd as i32);
    }
    close(pidfd);
}

fn main() {
    pidfd_namespaces();
    must(fs::create_dir_all(HERE), "mkdir");
    names();
    links();
    kept();
    control_groups();
    clocks();
    let _ = fs::remove_dir_all(HERE);
}
