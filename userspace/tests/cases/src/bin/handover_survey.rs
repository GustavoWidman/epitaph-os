//! `/sys/kernel/epitaph_handover` names what stands in the way of a start of
//! the next kernel under running programs, for each process and for a
//! thread that differs from its process. What it says of the first process has
//! to agree with that one's files in `/proc`. Linux has no such file.

use std::ffi::{c_int, c_ulong};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::{fs::PermissionsExt, net::UnixListener, process::CommandExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use cairn::{Format, Volume};
use cairn_tools::Image;
use cases::{
    aio::{Context, Iocb, POLL},
    autofs::mount_autofs,
    cputime::clock_of,
    fail,
    filter::{add_filter, ret, ALLOW, NEW_LISTENER},
    groups::Group,
    identity::expect,
    ip_bpf::{bpf, change, info, instruction, load, load_for, map, ARRAY, EXIT, MULTI, OUT},
    landlock::{add_beneath, open_path, Rules, SIGNAL, TRUNCATE},
    memory::{self, Region, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_READ, PROT_RW},
    mqueue::{event, notify, open_with, unlink, CREAT, THREAD},
    namespaces::{
        enter, mount, must, turns, umount, unshare, CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET,
        CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER, CLONE_NEWUTS, MS_BIND, MS_PRIVATE, MS_REC,
    },
    net::{socket_of, AF_INET, SOCK_RAW, SOCK_STREAM},
    netlink::{self, RTM_NEWNEIGH},
    networks::Machine,
    nftables::{self, Batch, NETLINK_NETFILTER},
    overlays::{self, Layers},
    packet_queues::{self, Queue},
    pty,
    raw::{at, call, text, Sys, CWD},
    served::{Answer, Hook, Server, Setup, S_IFREG},
    supervise::put_down,
    sys, timers,
    trace::{own_tid, ptrace, wait_status, SEIZE, WALL},
    tunnel::{Tunnel, IFF_NO_PI, IFF_TAP},
    turns::is_epitaph,
    unix::{pair, receive_files, send_files},
    uring::{register, set_up, setup, BufferRing, Op, Params, Ring, Sqe, Time},
    watches::{Inotify, IN_ATTRIB},
};
use fuse::proto::{flags, Opcode};

const FILE: &str = "/sys/kernel/epitaph_handover";
/// One that a child in a user namespace of its own opens.
const FILE_OF_ANOTHER: &str = "/tmp/handover-of-another";
/// `BPF_PROG_TYPE_CGROUP_DEVICE` and where a control group has it.
const FOR_DEVICES: u32 = 15;
const DEVICES: u32 = 6;
const LINK_CREATE: u64 = 28;
const ATTACH: u64 = 8;
const LOCK_EX: u64 = 2;
const LOCK_UN: u64 = 8;
/// `IPPROTO_ICMP`
const ICMP: i32 = 1;
const MSG_MORE: u64 = 0x8000;
/// What the record has a place for, whatever filesystem that is on. Sockets are
/// for [`look_at_sockets`], as it takes more than the link to tell.
const KEPT: [&str; 14] = [
    "/dev/console",
    "/dev/ttyS",
    "/dev/ttyAMA",
    "/dev/hvc",
    "/dev/null",
    "pipe:[",
    "anon_inode:[eventfd]",
    "anon_inode:[timerfd]",
    "anon_inode:[signalfd]",
    "anon_inode:[eventpoll]",
    "anon_inode:[pidfd]",
    // One on a disk or in memory may be watched.
    "anon_inode:inotify",
    "anon_inode:bpf-prog",
    "anon_inode:bpf-map",
];
/// What [`not_kept`] leads to.
const NOT_KEPT: &str = "anon_inode:[fanotify]";
const SUPERVISED: &str = "a supervisor answers for its calls";
const LOOP_SET_FD: c_ulong = 0x4c00;
const LOOP_CLR_FD: c_ulong = 0x4c01;
const LOOP_CTL_GET_FREE: c_ulong = 0x4c82;

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

/// A file of a kind that has no place in a record.
fn not_kept() -> OwnedFd {
    let group = must(call(Sys::fanotify_init, [0, 0]), "fanotify_init");
    // SAFETY: the call just made it, and nobody else has it.
    unsafe { OwnedFd::from_raw_fd(group as i32) }
}

/// The lines about the process `pid`, without its number and name.
fn lines(pid: u32) -> Vec<String> {
    lines_with(pid, "")
}

/// The lines about the process `pid` that have `thread` behind its name.
fn lines_with(pid: u32, thread: &str) -> Vec<String> {
    let name = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
    let start = format!("{pid} {}{thread}: ", name.trim_end());
    fs::read_to_string(FILE)
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix(&start))
        .map(String::from)
        .collect()
}

/// A filesystem of FUSE goes on with its server and the files that are open on
/// it, but not with one that the server has locked for a program.
fn look_at_servers() {
    let setup = Setup {
        flags: flags::FLOCK_LOCKS,
        ..Setup::default()
    };
    let locks: Hook = Box::new(|call, _| {
        let is_lock = call.is(Opcode::Setlk) || call.is(Opcode::Setlkw);
        is_lock.then(|| Answer::Ok(Vec::new()))
    });
    let server = Server::start("/tmp/handover-served", setup, locks);
    server.tree().put("file", S_IFREG | 0o644, b"some");
    let place = server.at("file");
    let file = must(File::open(&place), "a file at the server");
    let lock = |how| {
        let done = call(Sys::flock, [file.as_raw_fd() as u64, how]);
        must(done, "a lock at the server");
    };
    let look = |wanted: &[String], when: &str| {
        let mut own = lines(std::process::id());
        own.retain(|line| line.contains("/dev/fuse") || line.contains(&server.on));
        if own != wanted {
            fail(format!("{when} the survey says {own:?}, not {wanted:?}"));
        }
    };
    look(&[], "of an open file");
    lock(LOCK_EX);
    let number = file.as_raw_fd();
    let why = "a file that its server has locks on";
    let line = format!("descriptor {number} leads to {place}, on {why}");
    look(&[line], "of one with a lock");
    lock(LOCK_UN);
    look(&[], "of one without a lock again");
    drop(file);
    let on = server.on.clone();
    server.end();
    must(fs::remove_dir(&on), "the end of a mount");
}

fn ask_disk(file: &File, request: c_ulong, argument: c_int) -> c_int {
    // SAFETY: these requests take a number.
    let done = unsafe { ioctl(file.as_raw_fd(), request, c_ulong::from(argument as u32)) };
    if done < 0 {
        let why = std::io::Error::last_os_error();
        fail(format!("{request:#x} of a loop disk: {why}"));
    }
    done
}

/// The number of a loop disk that nobody uses, and the disk.
fn free_disk() -> (c_int, File) {
    let control = File::open("/dev/loop-control").unwrap();
    let number = ask_disk(&control, LOOP_CTL_GET_FREE, 0);
    let options = &mut File::options();
    let disk = options.read(true).write(true);
    (number, disk.open(format!("/dev/loop{number}")).unwrap())
}

/// A volume of Cairn on a loop disk goes on, with a file that has no name, until
/// somebody shuts it down.
fn look_at_volume() {
    const PLACE: &str = "/tmp/handover-cairn";
    const IMAGE: &str = "/tmp/handover-cairn.img";
    const EXT4_IOC_SHUTDOWN: c_ulong = 0x8004_587d;
    const NO_LOG_FLUSH: u32 = 2;
    let image = File::options();
    let image = { image }
        .read(true)
        .write(true)
        .create_new(true)
        .open(IMAGE);
    let image = must(image, IMAGE);
    must(image.set_len(320 << 20), IMAGE);
    let format = Format {
        uuid: [1; 16],
        label: b"survey",
        secret: [0; 16],
        now: 0,
    };
    let whole = must(Image::open(Path::new(IMAGE), 0, None, true), IMAGE);
    if let Err(why) = Volume::format(whole.unsynced(), &format) {
        fail(format!("a volume: {why:?}"));
    }
    let (number, disk) = free_disk();
    ask_disk(&disk, LOOP_SET_FD, image.as_raw_fd());
    let told = || {
        let all = fs::read_to_string(FILE).unwrap();
        let name = format!(": loop{number}: ");
        let of_mount = format!("{PLACE}, ");
        let is_of_it = |line: &&str| line.contains(&name) || line.contains(&of_mount);
        let own: Vec<_> = all.lines().filter(is_of_it).map(String::from).collect();
        own
    };

    must(fs::create_dir(PLACE), PLACE);
    let device = format!("/dev/loop{number}");
    must(mount(&device, PLACE, "cairn", 0), PLACE);
    let path = format!("{PLACE}/gone");
    let mut file = must(File::create(&path), &path);
    must(file.write_all(b"stays"), &path);
    must(fs::remove_file(&path), &path);
    assert_eq!(told(), [""; 0]);

    let root = must(File::open(PLACE), PLACE);
    let how: *const u32 = &NO_LOG_FLUSH;
    // SAFETY: the request reads one number.
    let done = unsafe { ioctl(root.as_raw_fd(), EXT4_IOC_SHUTDOWN, how) };
    assert_eq!(done, 0, "EXT4_IOC_SHUTDOWN");
    let why = format!("files: loop{number}: is shut down until its next mount");
    assert_eq!(told(), [why]);
    drop((file, root));
    must(umount(PLACE, 0), PLACE);
    assert_eq!(told(), [""; 0]);

    ask_disk(&disk, LOOP_CLR_FD, 0);
    must(fs::remove_dir(PLACE), PLACE);
    must(fs::remove_file(IMAGE), IMAGE);
}

/// A disk that is made of a file that no kernel finds again stands in the way
/// for as long as it is.
fn look_at_disks() {
    let layers = Layers::new("/tmp/handover-survey");
    // Each kernel makes the files of the lower layer itself.
    let own = format!("{}:/sys/kernel", layers.at("low2"));
    let options = layers.options("").replace(&layers.at("low2"), &own);
    must(
        overlays::mount(&layers.at("merged"), &options),
        "an overlay",
    );
    let path = layers.at("merged/image");
    fs::write(&path, [0; 1 << 16]).unwrap();
    let file = File::options().read(true).write(true).open(&path).unwrap();
    let (number, disk) = free_disk();
    let why = "a file on an overlay with a layer that the next kernel cannot have";
    let line = format!("disks: loop{number} is made of {why}");
    let is_told = || {
        let all = fs::read_to_string(FILE).unwrap();
        all.lines().any(|one| one == line)
    };
    if is_told() {
        fail(format!("{line}, before it is"));
    }
    ask_disk(&disk, LOOP_SET_FD, file.as_raw_fd());
    let while_it_is = is_told();
    ask_disk(&disk, LOOP_CLR_FD, 0);
    drop(disk);
    if !while_it_is {
        fail(format!("the survey does not say that {line}"));
    }
    if is_told() {
        fail(format!("{line}, after it was"));
    }
    drop(file);
    layers.unmount();
    fs::remove_dir_all(layers.at("")).unwrap();
}

/// Mounts that the next kernel cannot make as they are, each from a process of
/// its own that puts it where the first process sees it.
fn look_at_mounts() {
    const CGROUPS: &str = "/tmp/handover-cgroup2";
    const TERMINALS: &str = "/tmp/handover-devpts";
    let mode = |path: &str, mode| {
        let set = fs::set_permissions(path, PermissionsExt::from_mode(mode));
        must(set, path);
    };
    let sees = |place: &str, kind: &str, wanted: Option<&str>| {
        let start = format!("{place}, of type {kind}, is ");
        let found = lines(1);
        let found = found.iter().find_map(|line| line.strip_prefix(&start));
        // Another test may have some of these just then.
        if found != wanted {
            fail(format!(
                "of {place} the survey says {found:?}, not {wanted:?}"
            ));
        }
    };

    let gone = "a sysfs of a network namespace that is gone";
    with_mount("sysfs", CLONE_NEWNET, |place| {
        sees(place, "sysfs", Some(gone))
    });
    with_mount("proc", CLONE_NEWPID, |place| sees(place, "proc", None));
    with_mount("sysfs", 0, |place| sees(place, "sysfs", None));
    with_mount("mqueue", CLONE_NEWIPC, |place| {
        sees(
            place,
            "mqueue",
            Some("the message queues of an IPC namespace that nobody is in"),
        )
    });
    for kind in [
        "proc",
        "hugetlbfs",
        "ramfs",
        "debugfs",
        "tracefs",
        "fusectl",
        "rpc_pipefs",
    ] {
        with_mount(kind, 0, |place| sees(place, kind, None));
    }

    let other = "a filesystem whose owner or permissions were changed";
    with_mount("configfs", 0, |place| {
        sees(place, "configfs", None);
        in_first(|| mode(place, 0o700));
        sees(place, "configfs", Some(other));
        in_first(|| mode(place, 0o755));
        sees(place, "configfs", None);
    });

    with_mount("debugfs", 0, |place| {
        let file = format!("{place}/provoke-crash/DIRECT");
        in_first(|| mode(&file, 0o600));
        let other = "files of debugfs with other owners or permissions";
        sees(place, "debugfs", Some(other));
        in_first(|| mode(&file, 0o644));
        sees(place, "debugfs", None);
    });

    with_mount("mqueue", 0, |place| {
        let queue = format!("{place}/handover-survey");
        in_first(|| {
            drop(must(File::create(&queue), &queue));
            mode(place, 0o700);
        });
        sees(place, "mqueue", None);
        in_first(|| {
            mode(place, 0o1777);
            must(fs::remove_file(&queue), &queue);
        });
    });

    with_mount("efivarfs", 0, |place| {
        in_first(|| mode(place, 0o700));
        sees(place, "efivarfs", None);
        in_first(|| mode(place, 0o755));
    });

    with_mount("cgroup2", 0, |place| {
        assert_eq!(place, CGROUPS);
        sees(place, "cgroup2", None);
        in_first(|| mode(CGROUPS, 0o700));
        sees(place, "cgroup2", None);
        in_first(|| mode(CGROUPS, 0o555));
        sees(place, "cgroup2", None);
    });

    with_mount("devpts", 0, |place| {
        assert_eq!(place, TERMINALS);
        sees(place, "devpts", None);
        for path in ["/tmp/handover-devpts/ptmx", TERMINALS] {
            in_first(|| mode(path, 0o711));
            sees(place, "devpts", None);
        }
        let (here, there) = turns();
        let pid = sys::spawn(|| {
            enter_first();
            let options = &mut File::options();
            let terminal = options
                .read(true)
                .write(true)
                .open("/tmp/handover-devpts/ptmx");
            let terminal = must(terminal, "a terminal");
            there.pass();
            drop(terminal);
            0
        });
        here.take();
        sees(place, "devpts", None);
        here.give();
        expect_success(pid, "with a terminal");
    });
}

/// An autofs goes on if the first process could be its daemon.
fn look_at_autofs() {
    const PLACE: &str = "/tmp/handover-autofs";
    const FIFO: &str = "/tmp/handover-autofs-fifo";
    let why = |flags, pipe: fn() -> i32| {
        in_first(|| {
            must(unshare(flags), "unshare");
            // Only a child is in a new pid namespace.
            let pid = sys::spawn(|| {
                must(fs::create_dir_all(PLACE), PLACE);
                let options = format!("fd={},minproto=5,maxproto=5,direct", pipe());
                must(mount_autofs(PLACE, &options), PLACE);
                0
            });
            expect_success(pid, "who mounts an autofs");
        });
        let start = format!("{PLACE}, of type autofs, is ");
        let found = lines(1);
        let found = found.iter().find_map(|line| line.strip_prefix(&start));
        let found = found.map(String::from);
        in_first(|| {
            must(umount(PLACE, 0), PLACE);
            must(fs::remove_dir(PLACE), PLACE);
        });
        found
    };
    let pipe = || sys::pipe_pair().1;
    assert_eq!(why(0, pipe), None);
    let other = why(CLONE_NEWPID, pipe);
    assert_eq!(other.as_deref(), Some("an autofs of another pid namespace"));
    let fifo = why(0, || {
        let path = text(FIFO);
        const FIFO_MODE: u64 = 0o010_600;
        must(call(Sys::mknodat, [CWD, at(&path), FIFO_MODE, 0]), FIFO);
        let file = File::options().read(true).write(true).open(FIFO);
        let file = must(file, FIFO);
        must(fs::remove_file(FIFO), FIFO);
        file.into_raw_fd()
    });
    assert_eq!(fifo, None);
}

/// Whoever is alone in a mount namespace is told of what is in the way there.
fn look_at_other_mounts() {
    const PLACE: &str = "/tmp/handover-own";
    const SHOWN: [(u64, &str); 4] = [
        (CLONE_NEWUSER, "user"),
        (CLONE_NEWUTS, "uts"),
        // Has a copy of all mounts so far.
        (CLONE_NEWNS, "mnt"),
        (CLONE_NEWNET, "net"),
    ];
    let (here, there) = turns();
    let pid = sys::spawn(|| {
        must(fs::create_dir_all(PLACE), PLACE);
        must(unshare(CLONE_NEWNS), "a mount namespace");
        must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
        there.pass();
        must(mount("tmpfs", PLACE, "tmpfs", 0), "a tmpfs");
        there.pass();
        must(mount("devpts", PLACE, "devpts", 0), "a devpts");
        there.pass();
        let options = format!("fd={},minproto=5,maxproto=5,direct", sys::pipe_pair().1);
        must(mount_autofs(PLACE, &options), "an autofs");
        there.pass();
        for (flags, kind) in SHOWN {
            show(flags, kind, &format!("{PLACE}-{kind}"));
            there.pass();
        }
        0
    });
    let told = || {
        let mut all = lines(pid as u32);
        // Of the machine's own mounts another test may have some.
        all.retain(|line| line.starts_with(PLACE) || line.contains(" namespace is "));
        all.sort();
        all
    };
    let own = |kind: &str| format!("{PLACE}, of type {kind}, is ");
    let mut wanted = Vec::new();
    for more in [
        None,
        None,
        None,
        Some(own("autofs") + "an autofs of another mount namespace"),
        None,
        None,
        // What is mounted in the one that is shown.
        Some(own("autofs") + "an autofs of another mount namespace"),
        None,
    ] {
        here.take();
        wanted.extend(more);
        wanted.sort();
        assert_eq!(told(), wanted);
        here.give();
    }
    expect_success(pid, "in a mount namespace of its own");
    must(fs::remove_dir(PLACE), PLACE);
    for (_, kind) in SHOWN {
        let place = format!("{PLACE}-{kind}");
        must(fs::remove_file(&place), &place);
    }
}

/// Mounts on a file at `place` that of a namespace that nobody else keeps.
fn show(flags: u64, kind: &str, place: &str) {
    must(File::create(place), place);
    let (here, there) = turns();
    let pid = sys::spawn(|| {
        must(unshare(flags), kind);
        there.pass();
        0
    });
    here.take();
    must(
        mount(&format!("/proc/{pid}/ns/{kind}"), place, "", MS_BIND),
        place,
    );
    here.give();
    expect_success(pid, "with a namespace to show");
}

/// The files of namespaces that nobody is in any more.
fn look_at_kept_namespaces() {
    const PLACE: &str = "/tmp/handover-kept";
    must(fs::create_dir_all(PLACE), PLACE);
    let of_own = |kind: &str| -> OwnedFd {
        let path = format!("/proc/self/ns/{kind}");
        must(File::open(&path), &path).into()
    };
    // What one that ends sends of the namespaces of these kinds that it made.
    let made = |flags: u64, kind: &str| {
        sent_by(|| {
            must(unshare(flags), "new namespaces");
            if kind == "mnt" {
                must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
                let options = format!("fd={},minproto=5,maxproto=5,direct", sys::pipe_pair().1);
                must(mount_autofs(PLACE, &options), "an autofs");
            }
            of_own(kind)
        })
    };
    let own = std::process::id();
    let before = lines(own);
    let told = |file: &OwnedFd| {
        let mut all = lines(own);
        all.retain(|line| !before.contains(line));
        let start = format!("descriptor {} ", file.as_raw_fd());
        let of_file = |line: String| line.replace(&start, "it ");
        all.into_iter().map(of_file).collect::<Vec<_>>()
    };
    let nothing: [&str; 0] = [];
    for kind in ["user", "uts", "ipc", "net"] {
        assert_eq!(told(&of_own(kind)), nothing, "the {kind} namespace of all");
    }
    for (flags, kind) in [
        (CLONE_NEWUSER, "user"),
        (CLONE_NEWUTS, "uts"),
        (CLONE_NEWCGROUP, "cgroup"),
        (CLONE_NEWIPC, "ipc"),
        (CLONE_NEWNET, "net"),
    ] {
        assert_eq!(told(&made(flags, kind)), nothing, "a new one of {kind}");
    }
    let mounts = made(CLONE_NEWNS, "mnt");
    let in_the_way = [format!(
        "{PLACE}, of type autofs, is an autofs of another mount namespace"
    )];
    assert_eq!(told(&mounts), in_the_way);
    let [one, other] = pair(SOCK_STREAM);
    send_files(&one, b".", &[&mounts]);
    drop(mounts);
    assert_eq!(told(&one), in_the_way, "one on its way");
    drop((one, other));
    // The same mount in a tree that is in no namespace, by its name there.
    let tree = sent_by(|| {
        const OPEN_TREE_CLONE: u64 = 1;
        const AT_RECURSIVE: u64 = 0x8000;
        must(unshare(CLONE_NEWNS), "new mounts");
        must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
        must(mount("tmpfs", PLACE, "tmpfs", 0), "a tmpfs");
        let inner = format!("{PLACE}/inner");
        must(fs::create_dir(&inner), &inner);
        let options = format!("fd={},minproto=5,maxproto=5,direct", sys::pipe_pair().1);
        must(mount_autofs(&inner, &options), "an autofs");
        let flags = OPEN_TREE_CLONE | AT_RECURSIVE;
        let tree = call(Sys::open_tree, [CWD, at(&text(PLACE)), flags]);
        let tree = must(tree, "open_tree") as i32;
        // SAFETY: it is new, and nobody else has it.
        unsafe { OwnedFd::from_raw_fd(tree) }
    });
    let wanted = "/inner, of type autofs, is an autofs of a mount namespace that is gone";
    assert_eq!(told(&tree), [wanted], "a tree of mounts");
    drop(tree);
    // A service that has passed on its listener and ended.
    let listener = sent_by(|| {
        must(unshare(CLONE_NEWNS), "new mounts");
        must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
        // Each kernel makes the files of the lower layer itself.
        let layers = Layers::new(PLACE);
        let own = format!("{}:/sys/kernel", layers.at("low2"));
        let options = layers.options("").replace(&layers.at("low2"), &own);
        must(
            overlays::mount(&layers.at("merged"), &options),
            "an overlay",
        );
        let path = format!("{PLACE}/merged/listener");
        must(UnixListener::bind(&path), &path).into()
    });
    let [line] = &told(&listener)[..] else {
        fail(format!("of a listener: {:?}", told(&listener)));
    };
    let is_right = line.starts_with("it leads to /")
        && line.ends_with("/listener, on an overlay with a layer that the next kernel cannot have");
    assert!(is_right, "{line}");
    drop(listener);
    must(fs::remove_dir_all(PLACE), PLACE);
}

/// The file that `make` has in a process that ends.
fn sent_by(make: impl FnOnce() -> OwnedFd) -> OwnedFd {
    let [one, other] = pair(SOCK_STREAM);
    let pid = sys::spawn(|| {
        send_files(&one, b".", &[&make()]);
        0
    });
    expect_success(pid, "that passes a file on");
    receive_files(&other, &mut [0], 24, 0).2.remove(0)
}

/// Objects of System V go on, unless there are too many in one, and so do
/// queues of POSIX. Nobody but a file keeps the namespaces.
fn look_at_ipc() {
    let own = std::process::id();
    let before = lines(own);
    let told = |fill: &dyn Fn()| {
        let [one, other] = pair(SOCK_STREAM);
        let pid = sys::spawn(|| {
            must(unshare(CLONE_NEWIPC), "a new namespace");
            fill();
            let path = "/proc/self/ns/ipc";
            let file = must(File::open(path), path).into();
            send_files(&one, b".", &[&file]);
            0
        });
        expect_success(pid, "with a new namespace");
        let _file = receive_files(&other, &mut [0], 24, 0).2.remove(0);
        let mut all = lines(own);
        all.retain(|line| !before.contains(line));
        all
    };
    let nothing: [&str; 0] = [];
    let set_of = |count: u64| must(call(Sys::semget, [0, count, 0o600]), "semget");
    let few = || {
        must(call(Sys::shmget, [0, PAGE as u64, 0o600]), "shmget");
        must(call(Sys::msgget, [0, 0o600]), "msgget");
        set_of(3);
    };
    assert_eq!(told(&few), nothing, "a few objects");
    let limits = "/proc/sys/kernel/sem";
    let many = |count: u64| {
        let fill = || {
            must(fs::write(limits, "100000 1000000 500 100"), limits);
            set_of(count);
        };
        told(&fill)
    };
    assert_eq!(many(1 << 16), nothing, "many semaphores");
    let says = "there is a semaphore set with more than 65536 semaphores";
    assert_eq!(many((1 << 16) + 1), [says], "one too many");
    let messages = || {
        let limit = "/proc/sys/kernel/msgmnb";
        must(fs::write(limit, "100000"), limit);
        let id = must(call(Sys::msgget, [0, 0o600]), "msgget");
        let kind = [1u64];
        for _ in 0..(1 << 16) + 1 {
            let args = [id, kind.as_ptr() as u64, 0, 0];
            must(call(Sys::msgsnd, args), "msgsnd");
        }
    };
    let says = "there is a message queue with more than 65536 messages";
    assert_eq!(told(&messages), [says]);
    let queue = || {
        must(open_with("handover", CREAT, 0o600, None), "mq_open");
    };
    assert_eq!(told(&queue), nothing, "a queue");
}

/// The next kernel has the message queues of a namespace that somebody is in, and
/// tells nobody of messages through a socket.
fn look_at_queues() {
    let own = std::process::id();
    let before = lines(own);
    let created = || {
        must(unshare(CLONE_NEWIPC), "a new namespace");
        must(open_with("handover", CREAT, 0o600, None), "mq_open")
    };
    let [one, other] = pair(SOCK_STREAM);
    let pid = sys::spawn(|| {
        // SAFETY: nothing else has the descriptor.
        let queue = unsafe { OwnedFd::from_raw_fd(created()) };
        send_files(&one, b".", &[&queue]);
        0
    });
    expect_success(pid, "with a queue");
    let _queue = receive_files(&other, &mut [0], 24, 0).2.remove(0);
    let mut all = lines(own);
    all.retain(|line| !before.contains(line));
    let says = "leads to /handover, on the message queues of an IPC namespace that nobody is in";
    let [found] = &all[..] else {
        fail(format!(
            "of a queue that only a file has, the survey says {all:?}"
        ));
    };
    assert!(found.ends_with(says), "{found}");

    let [mut one, mut other] = [one, other].map(File::from);
    // One that lost its name is found by the descriptor.
    for (start, is_unlinked) in [("there is", false), ("leads to", true)] {
        let pid = sys::spawn(|| {
            const AF_NETLINK: u64 = 16;
            const SOCK_DGRAM: u64 = 2;
            let queue = created();
            let socket = must(call(Sys::socket, [AF_NETLINK, SOCK_DGRAM, 0]), "a socket");
            let cookie = [7u8; 32];
            let mut event = event(THREAD, socket as i32);
            event.value = cookie.as_ptr() as u64;
            must(notify(queue, Some(event)), "mq_notify");
            if is_unlinked {
                must(unlink("handover"), "mq_unlink");
            }
            must(one.write_all(b"."), "telling of it");
            loop {
                std::thread::park();
            }
        });
        must(other.read_exact(&mut [0]), "hearing of it");
        let found = lines(pid as u32);
        must(call(Sys::kill, [pid as u64, 9]), "kill");
        sys::wait(pid);
        let says = format!("{start} a message queue that tells a thread of messages");
        let own = found.iter().filter(|line| line.ends_with(&says));
        assert_eq!(own.count(), 1, "{found:?}");
    }
}

/// A mount in the directory of a process.
fn look_at_mount_of_process() {
    let place = format!("/proc/{}/task", std::process::id());
    let has = |wanted: bool| {
        let start = format!("{place}, of type ");
        let end = ", is a mount in the directory of a process";
        let found = lines(1);
        let mut found = found.iter().filter(|line| line.starts_with(&start));
        if found.next().is_some_and(|line| line.ends_with(end)) != wanted {
            fail(format!("the survey lacks {place}, or has it for nothing"));
        }
    };
    in_first(|| {
        must(mount("/tmp", &place, "", MS_BIND), &place);
    });
    has(true);
    in_first(|| {
        must(umount(&place, 0), &place);
    });
    has(false);
}

/// Has the caller see the mounts of the first process.
fn enter_first() {
    must(enter("/proc/1/ns/mnt", CLONE_NEWNS), "the first mounts");
}

/// Runs `body` where the mounts of the first process are.
fn in_first(body: impl FnOnce()) {
    let pid = sys::spawn(|| {
        enter_first();
        body();
        0
    });
    if sys::exit_code(sys::wait(pid)) != Some(0) {
        fail("a process among the first mounts fails");
    }
}

/// Runs `body` with the place of a filesystem of the `kind` that the first
/// process sees, made in new namespaces of the kinds `flags` asks for.
fn with_mount(kind: &str, flags: u64, body: impl FnOnce(&str)) {
    let place = format!("/tmp/handover-{kind}");
    in_first(|| {
        must(unshare(flags), "unshare");
        // Only a child is in a new pid namespace.
        let pid = sys::spawn(|| {
            must(fs::create_dir_all(&place), &place);
            must(mount(kind, &place, kind, 0), &place);
            0
        });
        if sys::exit_code(sys::wait(pid)) != Some(0) {
            fail(format!("no {kind}"));
        }
    });
    body(&place);
    in_first(|| {
        must(umount(&place, 0), &place);
        must(fs::remove_dir(&place), &place);
    });
}

/// Looks at the first process here and there, which it does not wait for.
fn compare() -> Result<(), String> {
    let first = lines(1);
    let check = |line: &str, is_so: bool| match first.iter().any(|one| one == line) {
        says if says == is_so => Ok(()),
        _ => Err(format!("{line}: that should be {is_so}, in {first:?}")),
    };
    let mounts = fs::read_to_string("/proc/1/mounts").unwrap();
    for mount in mounts.lines() {
        let fields: Vec<&str> = mount.split(' ').collect();
        let (place, kind) = (fields[1], fields[2]);
        let goes_on = match kind {
            _ if place == "/" => true,
            "ext4" | "cairn" | "tmpfs" | "devtmpfs" | "ramfs" | "hugetlbfs" => true,
            "proc" | "sysfs" | "debugfs" | "tracefs" | "fusectl" => true,
            // Of these it depends on what is in them.
            "cgroup2" | "devpts" | "mqueue" | "configfs" | "efivarfs" => continue,
            _ if place.contains('\\') => continue,
            _ => false,
        };
        let line = format!("{place}, of type {kind}, is ");
        if first.iter().any(|one| one.starts_with(&line)) == goes_on {
            let should = if goes_on { "not be" } else { "be" };
            return Err(format!("{line}: that should {should} in {first:?}"));
        }
    }

    for file in fs::read_dir("/proc/1/fd").unwrap() {
        let file = file.unwrap();
        let Ok(target) = fs::read_link(file.path()) else {
            continue;
        };
        let number = file.file_name().into_string().unwrap();
        let target = target.to_string_lossy();
        if target.starts_with("socket:[") {
            continue;
        }
        // Of other files it depends on their filesystem.
        let has = |starts: &[&str]| starts.iter().any(|start| target.starts_with(start));
        let line = format!("descriptor {number} leads to {target}");
        if has(&KEPT) {
            check(&line, false)?;
        } else if has(&["pipe:", "anon_inode:"]) {
            check(&line, true)?;
        }
    }

    for card in fs::read_dir("/sys/class/net").unwrap() {
        let name = card.unwrap().file_name().into_string().unwrap();
        let flags = fs::read_to_string(format!("/sys/class/net/{name}/flags")).unwrap();
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).unwrap();
        let line = format!("the network interface {name}");
        if name != "lo" && flags & 1 != 0 && !first.iter().any(|one| one.contains(&line)) {
            return Err(format!("{name} is up, and nothing of it in {first:?}"));
        }
    }

    let status = fs::read_to_string("/proc/1/status").unwrap();
    let field = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap().trim().to_string()
    };
    check("it is traced", field("TracerPid:") != "0")
}

/// Maps and programs may be there, but no map with more than the record has
/// room for, and no link.
fn look_at_bpf() {
    let group = Group::new("handover-bpf", "");
    let own = std::process::id();
    let says = |line: &str, wanted: bool, pid: u32| {
        let found = lines(pid);
        if found.iter().any(|one| one == line) != wanted {
            fail(format!("{line}: that should be {wanted} in {found:?}"));
        }
    };
    let programs = [instruction(0xb7, 0, 0, 0, 0), EXIT];
    let program = must(load_for(FOR_DEVICES, 0, &programs), "BPF_PROG_LOAD");
    // A record has room for 1 MiB with what is said of the map.
    let entries = 1 << 17;
    let largest = must(map(ARRAY, 4, entries - 64), "BPF_MAP_CREATE");
    let larger = must(map(ARRAY, 4, entries), "BPF_MAP_CREATE");
    for (fd, name) in [(program, "prog"), (largest, "map"), (larger, "map")] {
        let line = format!("descriptor {fd} leads to anon_inode:bpf-{name}");
        says(&line, false, own);
    }
    for (fd, is_told) in [(largest, false), (larger, true)] {
        let line = format!("BPF map {} is too large", info(fd)[1]);
        says(&line, is_told, 1);
    }
    let dir = group.open();
    let mut attributes = [0; 36];
    attributes[..3].copy_from_slice(&[program as u32, dir.as_raw_fd() as u32, DEVICES]);
    let link = must(bpf(LINK_CREATE, &mut attributes), "BPF_LINK_CREATE");
    let line = format!("descriptor {link} leads to anon_inode:bpf_link");
    says(&line, true, own);
    for fd in [link as i32, larger, largest, program] {
        cases::supervise::close(fd);
    }
    group.remove();
}

/// A socket keeps to the programs of its control group once that is gone, and
/// nothing names those any more.
fn look_at_sockets_of_gone() {
    let own = std::process::id();
    for has_program in [false, true] {
        let group = Group::new("handover-gone", "");
        if has_program {
            let programs = [instruction(0xb7, 0, 0, 0, 1), EXIT];
            let program = must(load(&programs), "BPF_PROG_LOAD");
            let attached = change(ATTACH, &group.open(), program, OUT, MULTI);
            must(attached, "BPF_PROG_ATTACH");
            cases::supervise::close(program);
        }
        group.set("cgroup.procs", own);
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let raw = must(socket_of(AF_INET, SOCK_RAW, ICMP), "a raw socket");
        Group::root().set("cgroup.procs", own);
        group.remove();
        let all = [
            (udp.as_raw_fd(), "UDP"),
            (tcp.as_raw_fd(), "TCP"),
            (raw.as_raw_fd(), "raw"),
        ];
        for (fd, kind) in all {
            let line = format!(
                "descriptor {fd} leads to a {kind} socket that keeps to the BPF programs of a \
                 control group that is gone"
            );
            let found = lines(own);
            if found.contains(&line) != has_program {
                fail(format!("{line}: that should be {has_program} in {found:?}"));
            }
        }
    }
}

/// A request may wait for a file, but not for the signals of a thread that has
/// ended, and not with too many others.
fn look_at_requests() {
    /// How many of one context a record has room for.
    const MOST: u32 = 32_766;
    const TOO_MANY: &str = "a context of io_setup has too many requests that wait";
    const LINE: &str = "a request of io_submit waits for the signals of a thread that has ended";
    let own = std::process::id();
    let context = Context::new(4);
    let (reader, _writer) = std::io::pipe().unwrap();
    let signals = 1u64 << (sys::SIGUSR2 - 1);
    let signals = call(Sys::signalfd4, [u64::MAX, &raw const signals as u64, 8, 0]);
    let signals = must(signals, "signalfd4") as i32;
    let poll = |file| Iocb {
        buf: 1,
        ..Iocb::new(POLL, file, 0)
    };
    let mut polls = [reader.as_raw_fd(), signals].map(poll);
    let expect = |wanted: &[&str], when| {
        let found = lines(own);
        let found: Vec<_> = found
            .iter()
            .filter(|line| line.contains("io_s"))
            .map(String::as_str)
            .collect();
        if found != wanted {
            fail(format!("{when}: {found:?} and not {wanted:?}"));
        }
    };
    must(context.submit(&mut polls), "io_submit");
    expect(&[], "with requests that wait");
    let from_another = || must(context.submit(&mut polls[1..]), "io_submit");
    std::thread::scope(|scope| scope.spawn(from_another).join().unwrap());
    expect(&[LINE], "with one of a thread that has ended");
    must(context.destroy(), "io_destroy");
    expect(&[], "once they are gone");
    cases::supervise::close(signals);

    let context = Context::new(MOST + 1);
    let mut polls: Vec<_> = (0..=MOST).map(|_| poll(reader.as_raw_fd())).collect();
    let (most, one_more) = polls.split_at_mut(MOST as usize);
    let submitted = context.submit(most);
    if submitted != Ok(MOST.into()) {
        fail(format!("io_submit of {MOST} requests: {submitted:?}"));
    }
    expect(&[], "with as many as may wait");
    must(context.submit(one_more), "io_submit");
    expect(&[TOO_MANY], "with one more");
    must(context.destroy(), "io_destroy");
}

/// A packet filter goes on, also with rules that need the connections that the
/// kernel tracks, or that translate addresses. What stands in the way of one is
/// told with the first process, as no process has it for itself.
fn look_at_rings() {
    let own = std::process::id();
    let expect = |wanted: Option<&str>, when: &str| {
        let mut found = lines(own);
        found.retain(|line| line.contains("io_uring"));
        let is_so = match wanted {
            Some(wanted) => found.len() == 1 && found[0].ends_with(wanted),
            None => found.is_empty(),
        };
        if !is_so {
            fail(format!("{when}: {found:?} and not {wanted:?}"));
        }
    };
    let registers = |op, argument: u64, count, why: &str| {
        let ring = Ring::new(4);
        must(ring.register(op, argument, count), why);
        expect(Some(&format!("leads to an io_uring {why}")), why);
    };

    let ring = Ring::new(4);
    ring.start(&[Sqe::nop(1), Sqe::nop(2)]);
    ring.push(Sqe::nop(3));
    expect(None, "a ring with entries and results");
    let (reader, _writer) = std::io::pipe().unwrap();
    const READABLE: u32 = 1;
    let time = Time::of(Duration::from_secs(1000));
    for (sqe, name) in [
        (
            Sqe::new(Op::POLL_ADD, 4).on(&reader).op_flags(READABLE),
            "POLL_ADD",
        ),
        (Sqe::new(Op::TIMEOUT, 4).at(time.address(), 1), "TIMEOUT"),
        (Sqe::new(Op::READ, 4).on(&reader).into(&mut [0; 1]), "READ"),
    ] {
        let ring = Ring::new(4);
        ring.start(&[sqe]);
        let why = format!("leads to an io_uring with a request of {name} that waits");
        expect(Some(&why), name);
        ring.start(&[Sqe::new(Op::ASYNC_CANCEL, 5).at(4, 0)]);
        ring.collect(2);
        expect(None, "once the request is over");
    }

    let polls = Ring::with(4, setup::SQPOLL);
    let why = "with a thread that submits for its program";
    expect(Some(&format!("leads to an io_uring {why}")), why);
    drop(polls);
    let file = [reader.as_raw_fd()];
    let files = file.as_ptr() as u64;
    registers(register::FILES, files, 1, "with registered files");
    let events = must(call(Sys::eventfd2, [0, 0]), "eventfd2") as i32;
    let event = &raw const events as u64;
    registers(register::EVENTFD, event, 1, "with an eventfd");
    cases::supervise::close(events);
    let page = Region::anonymous(1, MAP_PRIVATE);
    let vector = [page.at as u64, PAGE as u64];
    let vector = vector.as_ptr() as u64;
    registers(register::BUFFERS, vector, 1, "with registered buffers");
    let group = BufferRing {
        ring_addr: page.at as u64,
        ring_entries: 4,
        ..BufferRing::default()
    };
    let group = &raw const group as u64;
    let why = "with buffers for it to choose from";
    registers(register::PBUF_RING, group, 1, why);
    registers(register::PERSONALITY, 0, 0, "with registered credentials");
    // Of nothing but `IORING_REGISTER_PROBE`.
    let limit = [register::PROBE << 16, 0, 0, 0];
    let ring = Ring::with(4, setup::R_DISABLED);
    let limit = ring.register(register::RESTRICTIONS, limit.as_ptr() as u64, 1);
    must(limit, "restrict a ring");
    expect(Some("leads to an io_uring with restrictions"), "restricted");
    drop(ring);
    look_at_memory_of_rings(&expect);
    look_at_users_of_rings(&expect);
}

/// Rings in memory that their program gave them.
fn look_at_memory_of_rings(expect: &dyn Fn(Option<&str>, &str)) {
    const MADV_REMOVE: i32 = 9;
    let in_memory = |memory: &Region| {
        let mut params = Params::flags(setup::NO_MMAP | setup::NO_SQARRAY);
        params.cq_off.user_addr = memory.page(1) as u64;
        params.sq_off.user_addr = memory.page(3) as u64;
        must(set_up(16, &mut params), "a ring in given memory")
    };
    for sharing in [MAP_PRIVATE, MAP_SHARED] {
        let memory = Region::anonymous(4, sharing);
        let ring = in_memory(&memory);
        expect(None, "a ring in memory of its program");
        drop(ring);
    }
    let memory = Region::anonymous(4, MAP_SHARED);
    let ring = in_memory(&memory);
    must(memory.advise(3..4, MADV_REMOVE), "MADV_REMOVE");
    let why = "leads to an io_uring whose memory its program gave back";
    expect(Some(why), "MADV_REMOVE");
    drop((ring, memory));
    let file = memory::file(4);
    let memory = Region::map(4, PROT_RW, MAP_SHARED, file.as_raw_fd()).unwrap();
    let ring = in_memory(&memory);
    let why = "leads to an io_uring whose memory is a file";
    expect(Some(why), "a ring in a file");
    drop(ring);
}

/// What a thread and a process set besides their rings.
fn look_at_users_of_rings(expect: &dyn Fn(Option<&str>, &str)) {
    let ring = Ring::new(4);
    // The first slot that is free.
    let mut slot = [u32::MAX.into(), ring.as_raw_fd() as u64];
    let address = slot.as_mut_ptr() as u64;
    must(
        ring.register(register::RING_FDS, address, 1),
        "register a ring",
    );
    let line = "it registered an io_uring for itself";
    expect(Some(line), "with a registered ring");
    // The call left the number of the slot there.
    slot[1] = 0;
    let address = slot.as_mut_ptr() as u64;
    let given_back = ring.register(register::UNREGISTER_RING_FDS, address, 1);
    must(given_back, "give a ring back");
    expect(None, "without a registered ring");

    let mut limits = [1u32, 0];
    let address = limits.as_mut_ptr() as u64;
    let set = || {
        must(
            ring.register(register::IOWQ_MAX_WORKERS, address, 2),
            "limit the workers",
        )
    };
    set();
    let line = "it chose the workers of its io_uring";
    expect(Some(line), "with limited workers");
    // The call left the old limit there.
    set();
    expect(None, "with as many workers as before");
}

fn look_at_filter() {
    const NEW: u32 = 1 << 3;
    const HOOK: (&str, u32, i32) = ("filter", nftables::INPUT, 0);
    let told = || {
        let all = lines(1).into_iter();
        let all = all.filter(|line| line.contains("packet filter"));
        all.collect::<Vec<_>>()
    };
    let table = || Batch::new().table().chain("goes").set("set");
    let rule = |batch: Batch, chain, expressions: Vec<Vec<u8>>| batch.rule(chain, &[expressions]);
    let plain = |batch| rule(batch, "goes", nftables::verdict(nftables::DROP, ""));
    let goes_on = |batch: Batch| {
        let socket = netlink::open_of(NETLINK_NETFILTER, 0);
        let batch = batch.numbers("set", 0..9);
        let added = batch.send(&socket);
        let first = told();
        let removed = Batch::new().forget().send(&socket);
        if added.iter().chain(&removed).any(|&error| error != 0) {
            fail(format!(
                "a table came with {added:?} and went with {removed:?}"
            ));
        }
        if !first.is_empty() {
            fail(format!("a packet filter: {first:?}"));
        }
    };
    goes_on(plain(table()));
    goes_on(rule(plain(table()), "goes", nftables::in_state(NEW)));
    goes_on(table().base("to", ("nat", HOOK.1, HOOK.2), nftables::ACCEPT));

    // Packets wait for as long as the socket that decides about them is there.
    let queue = Queue::bind(&Machine::of(1), 5);
    let line = format!(
        "descriptor {} leads to a netlink socket that decides about packets of a packet filter",
        queue.socket.as_raw_fd()
    );
    let is_told = || lines(std::process::id()).contains(&line);
    if !is_told() {
        fail(format!("nobody says: {line}"));
    }
    if (queue.command(packet_queues::UNBIND), is_told()) != (0, false) {
        fail(format!("without a queue: {line}"));
    }
}

/// The network of the machine is told with the first process, too. Addresses,
/// routes and neighbors go on, so those of an interface that does not are in no
/// line of their own.
fn look_at_network() {
    const NAME: &str = "handover0";
    const CREATE: u16 = netlink::NLM_F_CREATE | netlink::NLM_F_EXCL;
    const NUD_PERMANENT: u16 = 0x80;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    let made = format!("the network interface {NAME} is no card");
    let before = lines(1);
    let look = |what: &str, added: &[&String]| {
        let all = lines(1);
        let is_new = |line: &&String| !before.contains(line);
        let new: Vec<_> = all.iter().filter(is_new).collect();
        if new != added {
            fail(format!("{what}: {new:?} came and not {added:?}"));
        }
    };

    let machine = Machine::of(1);
    if before.contains(&made) {
        fail(format!("{made}, before anybody made it"));
    }
    if machine.add("ipip", NAME, &[], &[]) != 0 {
        fail("no interface");
    }
    look("an interface", &[&made]);
    machine.raise(NAME);
    machine.address(NAME, "198.51.100.7/24");
    let mut neighbor = [0u8; 12];
    neighbor[0] = cases::net::AF_INET as u8;
    neighbor[4..8].copy_from_slice(&machine.index(NAME).to_ne_bytes());
    neighbor[8..10].copy_from_slice(&NUD_PERMANENT.to_ne_bytes());
    let who: [(u16, &[u8]); 2] = [
        (NDA_DST, &[198, 51, 100, 8]),
        (NDA_LLADDR, &[2, 0, 0, 0, 0, 1]),
    ];
    if machine.ask(RTM_NEWNEIGH, CREATE, &neighbor, &who) != 0 {
        fail("no neighbor");
    }
    look("an address, routes and a neighbor", &[&made]);

    if machine.remove(NAME) != 0 {
        fail("the interface does not go");
    }
    look("nothing", &[]);
}

/// A tunnel goes on with the file that has it open, also in a bridge.
fn look_at_tunnels() {
    const NAME: &str = "handover1";
    const BRIDGE: &str = "handover2";
    let own = std::process::id();
    let all = || [lines(1), lines(own)].concat();
    let machine = Machine::of(1);
    let before = all();
    let look = |what: &str, added: &[String]| {
        let mut new = all();
        new.retain(|line| !before.contains(line));
        if new != added {
            fail(format!("{what}: {new:?} came and not {added:?}"));
        }
    };
    let tunnel = machine.on(|| Tunnel::new(NAME, IFF_TAP | IFF_NO_PI));
    machine.raise(NAME);
    look("a tunnel", &[]);

    let made = machine.add("bridge", BRIDGE, &[], &[]);
    if (made, machine.enslave(NAME, BRIDGE)) != (0, 0) {
        fail("no bridge");
    }
    look("a tunnel in a bridge", &[]);
    if machine.remove(BRIDGE) != 0 {
        fail("the bridge does not go");
    }
    look("a tunnel that was in a bridge", &[]);

    let elsewhere = {
        let other = Machine::new();
        other.on(Tunnel::open)
    };
    look("one of another network", &[]);
    drop((elsewhere, tunnel));
    look("no tunnel", &[]);
}

/// A file remembers who opened it, and the domain of Landlock that they had.
/// A rule on the directory of a process is in the way of that.
fn look_at_openers() {
    let own = std::process::id();
    let before = lines(own);
    let own_place = &format!("/proc/{own}");
    let line = format!("a Landlock rule is on /{own}, in the directory of a process");
    let has_line = || lines(own).contains(&line);
    let looks = |what: &str, close: &mut dyn FnMut()| {
        if !has_line() {
            fail(format!(
                "with {what}, {line}: that should be in {:?}",
                lines(own)
            ));
        }
        close();
        if has_line() {
            fail(format!("{line}, after {what} went"));
        }
    };

    let mut taken = Some(opened_by_another("/dev/null", own_place));
    looks("a file", &mut || drop(taken.take()));
    let [one, other] = pair(SOCK_STREAM);
    let taken = opened_by_another("/dev/null", own_place);
    send_files(&other, b".", &[&taken]);
    drop(taken);
    let mut on_way = Some((one, other));
    looks("a file on its way", &mut || drop(on_way.take()));

    must(fs::write(FILE_OF_ANOTHER, [1; PAGE]), FILE_OF_ANOTHER);
    let map = |rule_on: &str| {
        let file = opened_by_another(FILE_OF_ANOTHER, rule_on);
        let mapped = Region::map(1, PROT_READ, MAP_SHARED, file.as_raw_fd());
        must(mapped, "mmap")
    };
    let mut mapped = Some(map(own_place));
    looks("a mapping", &mut || drop(mapped.take()));

    let others = (
        map("/tmp"),
        opened_by_another("/dev/null", "/proc/version"),
        opened_after("/dev/null", || {
            must(unshare(CLONE_NEWUSER | CLONE_NEWUTS), "other namespaces");
        }),
    );
    let with_others = lines(own);
    if with_others != before {
        fail(format!(
            "with files of others the survey says {with_others:?}, not {before:?}"
        ));
    }
    drop(others);
    must(fs::remove_file(FILE_OF_ANOTHER), FILE_OF_ANOTHER);
}

/// A rule on a file that the kernel has without a mount as well counts after
/// that is gone. An overlay keeps the domain of who mounted it.
fn look_at_domains() {
    const PLACE: &str = "/tmp/handover-confined";
    let (here, there) = turns();
    let pid = sys::spawn(|| {
        must(fs::create_dir_all(PLACE), PLACE);
        must(unshare(CLONE_NEWNS), "a mount namespace");
        must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
        must(mount("devtmpfs", PLACE, "devtmpfs", 0), "a devtmpfs");
        let rules = Rules::files(TRUNCATE);
        allow(&rules, &format!("{PLACE}/null"));
        there.pass();
        must(umount(PLACE, 0), PLACE);
        must(mount("tmpfs", PLACE, "tmpfs", 0), "a tmpfs");
        let [lower, upper, work, on] =
            ["lower", "upper", "work", "on"].map(|name| format!("{PLACE}/{name}"));
        for directory in [&lower, &upper, &work, &on] {
            must(fs::create_dir(directory), directory);
        }
        Rules::new(0, 0, SIGNAL).enforce();
        let options = format!("lowerdir={lower},upperdir={upper},workdir={work}");
        must(overlays::mount(&on, &options), "an overlay");
        there.pass();
        rules.enforce();
        drop(rules);
        there.pass();
        0
    });
    let told = || {
        let mut all = lines(pid as u32);
        all.retain(|line| line.starts_with(PLACE) || line.contains("Landlock"));
        all
    };
    let overlay = format!(
        "{PLACE}/on, of type overlay, is an overlay that somebody within a Landlock domain mounted"
    );
    let gone = "a Landlock rule is on a file, in a filesystem that is not mounted there any more";
    for wanted in [&[][..], &[&*overlay], &[gone, &*overlay]] {
        here.take();
        assert_eq!(told(), wanted);
        here.give();
    }
    expect_success(pid, "within a domain");
    must(fs::remove_dir(PLACE), PLACE);
}

fn allow(rules: &Rules, path: &str) {
    let (ruleset, place) = (rules.0.as_raw_fd(), open_path(path));
    let added = add_beneath(ruleset, place.as_raw_fd(), TRUNCATE);
    expect(added, Ok(0), path);
}

/// A file that a child opened which may truncate what is at `rule_on` only.
fn opened_by_another(path: &str, rule_on: &str) -> OwnedFd {
    opened_after(path, || {
        let rules = Rules::files(TRUNCATE);
        allow(&rules, rule_on);
        rules.enforce();
    })
}

/// A file that a child opened after it did `begin`.
fn opened_after(path: &str, begin: impl FnOnce()) -> OwnedFd {
    let (here, there) = turns();
    let child = sys::spawn(|| {
        begin();
        let _file = must(File::open(path), path);
        there.pass();
        0
    });
    here.take();
    let pidfd = must(call(Sys::pidfd_open, [child as u64, 0]), "pidfd_open");
    // The child has the files of this process and one more, which is the last.
    let taken = (0..64)
        .rev()
        .find_map(|number| call(Sys::pidfd_getfd, [pidfd, number, 0]).ok());
    let taken = taken.unwrap_or_else(|| fail("the child has no file"));
    here.give();
    sys::wait(child);
    cases::supervise::close(pidfd as i32);
    // SAFETY: the descriptor is nobody else's.
    unsafe { OwnedFd::from_raw_fd(taken as i32) }
}

/// A timer on the CPU time of a process that is gone never runs out, and no
/// record has a place for that process.
fn look_at_timers() {
    const GONE: &str = "it has a timer on the CPU time of something that is gone";
    let own = std::process::id();
    let is_told = || lines(own).iter().any(|line| line == GONE);
    let child = sys::spawn(|| {
        sleep(Duration::from_secs(3600));
        0
    });
    let made = timers::create_with(clock_of(child), timers::SIGEV_NONE, 0, 0, 0);
    let timer = made.unwrap_or_else(|errno| fail(format!("timer_create: {errno}")));
    if is_told() {
        fail(format!("{GONE}, while it is there"));
    }
    put_down(child);
    if !is_told() {
        fail(format!("{GONE}: that should be in {:?}", lines(own)));
    }
    timers::delete(timer);
    if is_told() {
        fail(format!("{GONE}, after it was deleted"));
    }
}

/// UNIX sockets have a place, but for some, and so has what is on its way
/// through them.
fn look_at_sockets() {
    let own = std::process::id();
    let look_for = |about: &str, wanted: &[&str]| {
        let mut told = lines(own);
        // Whoever started this program gave it the first three.
        told.retain(|line| line.contains(about));
        if told != wanted {
            fail(format!("about {about} the survey says {told:?}"));
        }
    };
    let [one, other] = pair(SOCK_STREAM);
    let number = one.as_raw_fd();
    let (behind, on_way) = (
        format!("descriptor {number} "),
        format!("through descriptor {number} "),
    );
    look_for(&behind, &[]);

    // A datagram has to have all its parts.
    let datagrams = UdpSocket::bind("127.0.0.1:0").unwrap();
    datagrams.connect(datagrams.local_addr().unwrap()).unwrap();
    let of_datagrams = format!("descriptor {} ", datagrams.as_raw_fd());
    look_for(&of_datagrams, &[]);
    let part = b"part";
    let args = [
        datagrams.as_raw_fd() as u64,
        part.as_ptr() as u64,
        part.len() as u64,
        MSG_MORE,
        0,
        0,
    ];
    must(call(Sys::sendto, args), "send of a part");
    let line = "leads to a UDP socket that has a datagram that waits for the rest of it";
    look_for(&of_datagrams, &[&format!("{of_datagrams}{line}")]);
    drop(datagrams);

    send_files(&other, b".", &[&not_kept()]);
    let line = format!("a file on its way through descriptor {number} leads to {NOT_KEPT}");
    look_for(&on_way, &[&line]);

    let path = "/tmp/handover-survey-lock";
    let locked = OwnedFd::from(File::create(path).unwrap());
    fs::remove_file(path).unwrap();
    must(
        call(Sys::flock, [locked.as_raw_fd() as u64, LOCK_EX]),
        "flock",
    );
    send_files(&other, b".", &[&locked]);
    drop(locked);
    look_for(&on_way, &[&line]);
    drop((one, other));

    let path = "/tmp/handover-survey-socket";
    let listener = UnixListener::bind(path).unwrap();
    fs::remove_file(path).unwrap();
    let behind = format!("descriptor {} ", listener.as_raw_fd());
    look_for(&behind, &[]);
}

/// Has a second thread with a listener for its calls, until it is killed.
fn wait() {
    std::thread::spawn(|| {
        let tid = call(Sys::gettid, []).unwrap();
        add_filter(NEW_LISTENER, &[ret(ALLOW)]).unwrap();
        let number = (tid as u32).to_ne_bytes();
        let _ = call(Sys::write, [1, number.as_ptr() as u64, 4]);
        let mut byte = 0_u8;
        let _ = call(Sys::read, [0, &raw mut byte as u64, 1]);
    });
    let _ = std::io::stdin().read(&mut [0]);
}

/// A process gets its lines, and a thread those in which it differs.
fn look_at_threads() {
    // A program with many tests in it knows by its name which one it is.
    let own = std::env::args_os().next().unwrap();
    let mut child = Command::new("/proc/self/exe")
        .arg0(own)
        .arg("wait")
        .stdin(not_kept())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut number = [0; 4];
    let mut out = child.stdout.take().unwrap();
    out.read_exact(&mut number).unwrap();
    let thread = format!(", thread {}", u32::from_ne_bytes(number));
    let (of_child, of_thread) = (lines(child.id()), lines_with(child.id(), &thread));
    let has = |lines: &[String], line: &str| lines.iter().any(|one| one.starts_with(line));
    let on_input = &format!("descriptor 0 leads to {NOT_KEPT}");
    let on_pipe = "descriptor 1 ";
    if !has(&of_child, on_input) || has(&of_child, on_pipe) || has(&of_child, SUPERVISED) {
        fail(format!("of a child the survey says {of_child:?}"));
    }
    // The descriptors are those of the process.
    if !has(&of_thread, SUPERVISED) || has(&of_thread, on_input) {
        fail(format!("of its thread the survey says {of_thread:?}"));
    }
    child.kill().unwrap();
    child.wait().unwrap();
}

/// A thread that has ended is there until its tracer hears of that, which one
/// under the next kernel could not.
fn look_at_traced_thread() {
    let (here, there) = turns();
    let (tids, tid_of) = sys::pipe_pair();
    let child = sys::spawn(|| {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                must(pty::write(tid_of, &own_tid().to_ne_bytes()), "write");
                there.pass();
            });
        });
        there.pass();
        0
    });
    let tid = pty::read_exactly(tids, 4).try_into().unwrap();
    let tid = i32::from_ne_bytes(tid);
    must(ptrace(SEIZE, tid, 0, 0), "PTRACE_SEIZE");
    let line = "it has yet to collect a thread that it traced";
    let is_told = || lines(std::process::id()).iter().any(|one| one == line);
    pty::expect_soon(is_told, false, "of a thread that runs");
    here.take();
    here.give();
    pty::expect_soon(is_told, true, "of a thread that has ended");
    must(wait_status(tid, WALL), "waiting for a thread");
    pty::expect_soon(is_told, false, "of a thread that is collected");
    here.take();
    here.give();
    expect_success(child, "whose thread was traced");
    pty::close(tids);
    pty::close(tid_of);
}

/// What watches a file that the next kernel does not find by its number stands
/// in the way.
fn look_at_watches() {
    let inotify = Inotify::open();
    let start = format!("descriptor {} ", inotify.fd);
    let sees = |wanted: Option<&str>| {
        let found = lines(std::process::id());
        let found = found.iter().find_map(|line| line.strip_prefix(&start));
        if found != wanted {
            fail(format!(
                "of a watch the survey says {found:?}, not {wanted:?}"
            ));
        }
    };
    let path = "/tmp/handover-watched";
    fs::write(path, "").unwrap();
    inotify.add(path, IN_ATTRIB);
    sees(None);
    let made = inotify.add("/proc/version", IN_ATTRIB);
    sees(Some(
        "watches a file on a filesystem whose files the kernel makes itself",
    ));
    inotify.remove(made).unwrap();
    sees(None);
    fs::remove_file(path).unwrap();
}

/// Openings of files that the kernel writes. The next one cannot go on with
/// some.
fn look_at_written() {
    let sees = |pid: u32, file: &File, wanted: Option<&str>| {
        let start = format!("descriptor {} leads to ", file.as_raw_fd());
        let found = lines(pid);
        let found = found.iter().find_map(|line| line.strip_prefix(&start));
        if found != wanted {
            fail(format!("the survey says {found:?}, not {wanted:?}"));
        }
    };
    let own = std::process::id();
    let open = |path: &str| must(File::open(path), path);

    const PRESSURE: &str = "/proc/pressure/cpu";
    let options = &mut File::options();
    let trigger = must(options.read(true).write(true).open(PRESSURE), PRESSURE);
    sees(own, &trigger, None);
    must((&trigger).write_all(b"some 150000 1000000\0"), PRESSURE);
    sees(own, &trigger, None);

    let (here, there) = turns();
    let pid = sys::spawn(|| {
        there.take();
        0
    });
    let of_child = open(&format!("/proc/{pid}/status"));
    sees(own, &of_child, None);
    here.give();
    sys::wait(pid);
    // Nobody reads anything from it any more, under either kernel.
    sees(own, &of_child, None);

    // Each goes back to where it was.
    let controllers = Group::root().at("cgroup.controllers");
    let places = [
        // Nobody has that network any more.
        (
            CLONE_NEWNET,
            "net",
            "/proc/sys/net/ipv4/ip_forward",
            Some("of a network namespace that is gone"),
        ),
        (CLONE_NEWCGROUP, "cgroup", &controllers, None),
    ];
    for (kind, file, path, in_the_way) in places {
        let pid = sys::spawn(|| {
            let first = open(&format!("/proc/self/ns/{file}"));
            must(unshare(kind), "unshare");
            let setting = open(path);
            must(call(Sys::setns, [first.as_raw_fd() as u64, kind]), "setns");
            let of_other = in_the_way.map(|why| format!("{path}, {why}"));
            sees(std::process::id(), &setting, of_other.as_deref());
            0
        });
        expect_success(pid, &format!("with a file of another {file} namespace"));
    }

    let (here, there) = turns();
    let pid = sys::spawn(|| {
        let mut maps = open("/proc/self/maps");
        must(maps.read_exact(&mut [0]), "maps");
        must(std::os::unix::fs::chroot("/tmp"), "chroot");
        there.pass();
        must(maps.read_to_end(&mut Vec::new()), "maps");
        there.pass();
        0
    });
    here.take();
    let descriptor = |pid| {
        let found = lines(pid);
        found.into_iter().find(|line| line.contains("/maps"))
    };
    let found = descriptor(pid as u32);
    let says =
        |line: &String| line.ends_with(&format!("/proc/{pid}/maps, half read from another root"));
    if !found.as_ref().is_some_and(says) {
        fail(format!(
            "of a table with other names the survey says {found:?}"
        ));
    }
    here.pass();
    if let Some(found) = descriptor(pid as u32) {
        fail(format!("of a table that is over the survey says {found}"));
    }
    here.give();
    expect_success(pid, "with another root");
}

fn expect_success(pid: sys::Pid, who: &str) {
    if sys::exit_code(sys::wait(pid)) != Some(0) {
        fail(format!("the process {who} fails"));
    }
}

/// A mapping of a file may be shared and keep a lock, and one may be of a segment
/// that has an owner of its own.
fn look_at_mappings() {
    const LOCK_EX: u64 = 2;
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    let path = "/tmp/handover-mapped";
    let options = &mut File::options();
    let options = options.read(true).write(true).create(true).truncate(true);
    let file = options.open(path).unwrap();
    file.set_len(PAGE as u64).unwrap();
    call(Sys::flock, [file.as_raw_fd() as u64, LOCK_EX]).unwrap();
    let mapped = Region::map(1, PROT_RW, MAP_SHARED, file.as_raw_fd()).unwrap();
    drop(file);
    let line = |start: u64| {
        let start = format!("{start:x}-{:x} ", start + PAGE as u64);
        let found = lines(std::process::id()).into_iter();
        let mut found = found.filter_map(|line| Some(line.strip_prefix(&start)?.to_string()));
        found.next()
    };
    let found = line(mapped.at as u64);
    if found.is_some() {
        fail(format!("of a mapped file the survey says {found:?}"));
    }
    fs::remove_file(path).unwrap();

    let id = call(Sys::shmget, [0, PAGE as u64, IPC_CREAT | 0o600]).unwrap();
    let at = call(Sys::shmat, [id, 0, 0]).unwrap();
    let found = line(at);
    call(Sys::shmdt, [at]).unwrap();
    call(Sys::shmctl, [id, IPC_RMID, 0]).unwrap();
    if found.is_some() {
        fail(format!("of a segment the survey says {found:?}"));
    }

    let has_too_many = || {
        let found = lines(std::process::id());
        let line = "it has more mappings than the next kernel takes";
        found.iter().any(|found| found == line)
    };
    let pages = 40_000;
    let region = Region::anonymous(pages, MAP_PRIVATE);
    for (cut, wanted) in [(0..pages / 2, false), (pages / 2..pages, true)] {
        // Each page then has a mapping of its own.
        for page in cut.step_by(2) {
            region.protect(page..page + 1, PROT_READ);
        }
        if has_too_many() != wanted {
            fail(format!("of many mappings the survey says {}", !wanted));
        }
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("wait") {
        return wait();
    }
    cases::namespaces::with_sys(|| {
        if !is_epitaph() {
            return;
        }
        let mode = fs::metadata(FILE).unwrap().permissions().mode() & 0o777;
        if mode != 0o400 {
            fail(format!("the survey has the mode {mode:o}"));
        }

        look_at_threads();
        look_at_traced_thread();
        look_at_sockets();
        look_at_openers();
        look_at_domains();
        look_at_timers();
        look_at_filter();
        look_at_bpf();
        look_at_sockets_of_gone();
        look_at_requests();
        look_at_rings();
        look_at_network();
        look_at_tunnels();
        look_at_disks();
        look_at_volume();
        look_at_servers();
        look_at_mounts();
        look_at_autofs();
        look_at_other_mounts();
        look_at_mount_of_process();
        look_at_kept_namespaces();
        look_at_ipc();
        look_at_queues();
        look_at_watches();
        look_at_written();
        look_at_mappings();

        let mut tries = 0;
        while let Err(difference) = compare() {
            tries += 1;
            if tries == 20 {
                fail(difference);
            }
            sleep(Duration::from_millis(50));
        }
    });
}
