// standalone: Executes a copy of itself.
//! User namespaces: the maps of ids and who may write them, what ids show
//! as on either side, and how far the capabilities in one reach.

use std::ffi::{c_int, c_void};
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicU32, Ordering};

use cases::identity::{
    all_caps, become_user, become_user_with, cap, expect, install, isolated, report_if_asked, run,
    Identity, CAP_SYS_CHROOT, GROUP, USER,
};
use cases::namespaces::*;
use cases::raw::*;
use cases::sys::{self, SigInfo};
use cases::ucred::{self, Ucred};

const HERE: &str = "/tmp/user_namespaces";
const OVERFLOW: u32 = 65534;

const PR_SET_DUMPABLE: u64 = 4;
const NS_GET_USERNS: u64 = 0xb701;
const NS_GET_PARENT: u64 = 0xb702;
const NS_GET_NSTYPE: u64 = 0xb703;
const NS_GET_OWNER_UID: u64 = 0xb704;

fn path(name: &str) -> String {
    format!("{HERE}/{name}")
}

fn errno<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

fn ids() -> (u32, u32) {
    let own = Identity::own();
    (own.uids[1], own.gids[1])
}

/// Becomes a user whose files in `/proc` are its own, as after `execve`.
fn log_in(uid: u32, gid: u32, groups: &[u32]) {
    become_user(uid, gid, groups);
    must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "dumpable");
}

fn kill(pid: i32, signal: i32) -> Result<u64, i32> {
    call(Sys::kill, [pid as u64, signal as u64])
}

/// A user without privileges makes a namespace and maps itself to root in
/// it.
fn alone() {
    isolated(|| {
        log_in(1000, 100, &[100, 200]);
        let before = namespace("self", "user");
        let parent = fs::File::open("/proc/self/ns/user").expect("the namespace");
        must(unshare(CLONE_NEWUSER), "unshare");
        expect(namespace("self", "user") == before, false, "the same one");
        expect(ids(), (OVERFLOW, OVERFLOW), "ids without a map");
        expect(Identity::own().effective, all_caps(), "capabilities");
        expect(&*get("self", "uid_map"), "", "the map");
        expect(&*get("self", "setgroups"), "allow\n", "setgroups");
        expect(call(Sys::setuid, [0]), Err(EINVAL), "an id without a name");
        expect(call(Sys::setgroups, [0, 0]), Err(EPERM), "no groups yet");

        for wrong in ["", "0", "0 1000", "0 1000 0", "0 1000 1 1", "a 1000 1"] {
            let text = format!("{wrong}\n");
            expect(put("self", "uid_map", &text), Err(EINVAL), wrong);
        }
        for refused in ["0 1001 1", "0 1000 2", "0 0 1"] {
            let error = put("self", "uid_map", refused);
            expect(error, Err(EPERM), refused);
        }
        let groups = put("self", "gid_map", "0 100 1");
        expect(groups, Err(EPERM), "groups with setgroups");
        expect(put("self", "setgroups", "no"), Err(EINVAL), "another word");
        must(put("self", "setgroups", "deny"), "deny");
        expect(put("self", "setgroups", "allow"), Err(EPERM), "allow");
        must(put("self", "gid_map", "0 100 1"), "a map of groups");
        must(put("self", "uid_map", "0 1000 1\n"), "a map of users");
        let again = put("self", "uid_map", "0 1000 1");
        expect(again, Err(EPERM), "a second map");
        expect(&*get("self", "uid_map"), "0 1000 1\n", "the map");
        expect(&*get("self", "setgroups"), "deny\n", "setgroups");

        expect(ids(), (0, 0), "ids");
        expect(Identity::own().groups, vec![0, OVERFLOW], "groups");
        expect(call(Sys::getuid, []), Ok(0), "getuid");
        expect(call(Sys::setgroups, [0, 0]), Err(EPERM), "denied groups");
        expect(call(Sys::setuid, [1]), Err(EINVAL), "another id");
        expect(call(Sys::setuid, [0]), Ok(0), "its own id");
        let back = call(Sys::setns, [parent.as_raw_fd() as u64, 0]);
        expect(back, Err(EPERM), "the way back");
        let own = fs::File::open("/proc/self/ns/user").expect("the namespace");
        let same = call(Sys::setns, [own.as_raw_fd() as u64, 0]);
        expect(same, Err(EINVAL), "where it is");
        files();
        host();
        programs();
        mounts();
    });
}

/// What the owner of the namespace may do to files, and to nobody else's.
fn files() {
    must(fs::write(path("own"), "x"), "a file");
    let seen = |name: &str| {
        fs::metadata(path(name))
            .map(|meta| (meta.uid(), meta.gid()))
            .ok()
    };
    expect(seen("own"), Some((0, 0)), "its own file");
    expect(seen("secret"), Some((OVERFLOW, OVERFLOW)), "root's file");
    expect(
        errno(chown(path("own"), Some(5), None)),
        Some(EINVAL),
        "no such user",
    );
    expect(errno(chown(path("own"), Some(0), Some(0))), None, "itself");
    expect(
        errno(fs::read(path("secret"))),
        Some(EACCES),
        "root's secret",
    );
    expect(
        errno(fs::write(path("secret"), "")),
        Some(EACCES),
        "a write to it",
    );
    expect(
        errno(chown(path("secret"), Some(0), None)),
        Some(EPERM),
        "taking it",
    );
    let open = fs::Permissions::from_mode(0o666);
    expect(
        errno(fs::set_permissions(path("secret"), open)),
        Some(EPERM),
        "opening it",
    );
    expect(
        errno(fs::read(path("half"))),
        Some(EACCES),
        "its own group's",
    );
    expect(
        errno(fs::remove_file(path("sticky/root"))),
        Some(EPERM),
        "sticky",
    );
}

/// Nothing outside takes the capabilities in here.
fn host() {
    let name = text("stolen");
    expect(
        call(Sys::sethostname, [at(&name), 6]),
        Err(EPERM),
        "sethostname",
    );
    expect(mount("tmpfs", "/tmp", "tmpfs", 0), Err(EPERM), "mount");
    // SAFETY: asks for nothing but a number.
    let parent = unsafe { sys::getppid() };
    expect(kill(parent, 0), Err(EPERM), "kill");
    let node = text(&path("node"));
    let device = [CWD, at(&node), 0o020666, 0x103];
    expect(call(Sys::mknodat, device), Err(EPERM), "a device");
    expect(
        call(Sys::setpriority, [0, 0, -5i64 as u64]),
        Err(EACCES),
        "setpriority",
    );
    let limit = [u64::MAX; 2];
    let nofile = [0, 7, limit.as_ptr() as u64, 0];
    expect(call(Sys::prlimit64, nofile), Err(EPERM), "a higher limit");
    let sysctl = fs::write("/proc/sys/kernel/hostname", "stolen");
    expect(errno(sysctl), Some(EACCES), "a sysctl");
    let root = text("/");
    expect(call(Sys::chroot, [at(&root)]), Ok(0), "chroot");
}

/// Set-user-ID programs of users without a name are run like others.
fn programs() {
    let of_root = run(&path("setuid"), || ());
    let of_root = of_root.unwrap_or_else(|err| cases::fail(format!("execve: {err}")));
    expect(of_root.uids, [0; 4], "the ids of a program of root's");
    expect(of_root.secure, false, "its privileges");
    expect(of_root.effective, all_caps(), "its capabilities");
}

/// A namespace of mounts that came from outside keeps them as they are.
fn mounts() {
    must(unshare(CLONE_NEWNS), "a namespace of mounts");
    let file = fs::File::open("/proc/self/ns/mnt").expect("the namespace");
    let owner = call(Sys::ioctl, [file.as_raw_fd() as u64, NS_GET_USERNS, 0]);
    let owner = format!("/proc/self/fd/{}", must(owner, "its owner"));
    let owner = fs::read_link(owner).expect("a link");
    expect(
        owner.to_str() == Some(&namespace("self", "user")),
        true,
        "the owner",
    );

    expect(umount(HERE, 0), Err(EINVAL), "a locked mount");
    let looser = mount("", HERE, "", MS_REMOUNT | MS_BIND);
    expect(looser, Err(EPERM), "without nosuid");
    let tighter = MS_REMOUNT | MS_BIND | MS_NOSUID | MS_NODEV;
    must(mount("", HERE, "", tighter), "with nodev");
    expect(
        mount("", HERE, "", MS_REMOUNT | MS_NOSUID),
        Err(EPERM),
        "the filesystem",
    );
    expect(
        mount("d", &path("shared"), "devtmpfs", 0),
        Err(EPERM),
        "a devtmpfs",
    );
    expect(
        mount("p", &path("shared"), "proc", 0),
        Err(EPERM),
        "another's procfs",
    );
    expect(
        mount("s", &path("shared"), "sysfs", 0),
        Err(EPERM),
        "another's sysfs",
    );

    must(mount("tmpfs", &path("own_dir"), "tmpfs", 0), "a tmpfs");
    let root = fs::metadata(path("own_dir"))
        .map(|meta| (meta.uid(), meta.gid()))
        .ok();
    expect(root, Some((0, 0)), "its root");
    must(fs::write(path("own_dir/file"), "x"), "a file");
    must(umount(&path("own_dir"), 0), "its own umount");
    must(
        mount(&path("own_dir"), &path("shared"), "", MS_BIND),
        "a bind",
    );
    must(umount(&path("shared"), 0), "its own umount");
    must(fs::write("/dev/null", "x"), "a device of the host's");
}

static SENDER: AtomicU32 = AtomicU32::new(u32::MAX);

extern "C" fn note_sender(_signal: c_int, info: *mut SigInfo, _context: *mut c_void) {
    // SAFETY: the kernel passes a valid siginfo_t to an SA_SIGINFO handler.
    SENDER.store(unsafe { (*info).uid }, Ordering::SeqCst);
}

/// Root maps a range for a child, and each shows the other's ids its way.
fn mapped() {
    let handler = note_sender as extern "C" fn(c_int, *mut SigInfo, *mut c_void) as usize;
    sys::set_handler(sys::SIGUSR1, handler, sys::SA_SIGINFO | sys::SA_RESTART);
    let (ours, theirs) = turns();
    let (our_end, their_end) = ucred::pair();
    let child = sys::spawn(|| {
        must(unshare(CLONE_NEWUSER), "unshare");
        theirs.pass();
        expect(
            &*get("self", "uid_map"),
            "0 100000 1000\n1000 1000 1\n",
            "the map",
        );
        must(call(Sys::setresgid, [0; 3]), "setresgid");
        must(call(Sys::setresuid, [0; 3]), "setresuid");
        must(call(Sys::setgroups, [0, 0]), "setgroups");

        let parent = ucred::receive(&their_end);
        expect((parent.uid, parent.gid), (OVERFLOW, OVERFLOW), "the sender");
        // SAFETY: asks for nothing but a number.
        let pid = unsafe { sys::getpid() };
        let claim = |uid, gid| ucred::send(&their_end, Some(Ucred { pid, uid, gid }));
        must(ucred::send(&their_end, None), "its ids");
        must(claim(5, 6), "other ids of its namespace");
        expect(claim(5000, 0), Err(EINVAL), "an id without a name");
        let made = ucred::peer(&their_end);
        expect((made.uid, made.gid), (OVERFLOW, OVERFLOW), "the peer");

        ranges();
        // SAFETY: as above.
        expect(
            kill(unsafe { sys::getppid() }, sys::SIGUSR1),
            Err(EPERM),
            "kill",
        );
        theirs.pass();
        expect(
            SENDER.load(Ordering::SeqCst),
            OVERFLOW,
            "the signal's sender",
        );
        theirs.pass();
        0
    });
    ours.take();
    let process = child.to_string();
    let both = "0 100000 1000\n1000 1000 1\n";
    must(put(&process, "gid_map", both), "gid_map");
    must(put(&process, "uid_map", both), "uid_map");
    expect(&*get(&process, "uid_map"), both, "the map from outside");
    must(ucred::send(&our_end, None), "a message");
    ours.give();
    let own = ucred::receive(&our_end);
    expect(
        (own.pid, own.uid, own.gid),
        (child, 100000, 100000),
        "a sender",
    );
    let other = ucred::receive(&our_end);
    expect((other.uid, other.gid), (100005, 100006), "a claimed one");

    ours.take();
    let made = fs::metadata(path("shared/theirs")).map(|meta| (meta.uid(), meta.gid()));
    expect(made.ok(), Some((100007, 100000)), "the owner outside");
    let of = fs::metadata(format!("/proc/{process}")).map(|meta| meta.uid());
    expect(of.ok(), Some(100000), "the owner of the process");
    let status = must(
        fs::read_to_string(format!("/proc/{process}/status")),
        "status",
    );
    let uids = status.lines().find(|line| line.starts_with("Uid:"));
    expect(
        uids,
        Some("Uid:\t100000\t100000\t100000\t100000"),
        "its ids",
    );
    must(kill(child, sys::SIGUSR1), "kill");
    ours.pass();
    isolated(|| {
        // Who only shares an id with the namespace's root owns nothing in it.
        become_user(1000, 1000, &[]);
        expect(kill(child, 0), Err(EPERM), "a stranger");
    });
    ours.give();
    expect(sys::wait(child), 0, "the child");
}

/// In the child of [`mapped`]: files of its users, and of others.
fn ranges() {
    let own = path("shared/theirs");
    must(fs::write(&own, "x"), "a file");
    must(chown(&own, Some(7), None), "chown");
    must(
        fs::set_permissions(&own, fs::Permissions::from_mode(0o600)),
        "chmod",
    );
    must(fs::read(&own), "a file of one of its users");
    expect(
        errno(chown(&own, Some(2000), None)),
        Some(EINVAL),
        "nobody's id",
    );
    let half = fs::metadata(path("half")).map(|meta| (meta.uid(), meta.gid()));
    expect(
        half.ok(),
        Some((1000, OVERFLOW)),
        "a file of one and not the other",
    );
    expect(errno(fs::read(path("half"))), Some(EACCES), "to read it");
    expect(
        errno(chown(path("half"), Some(0), None)),
        Some(EPERM),
        "to take it",
    );
    expect(
        errno(fs::set_permissions(
            path("half"),
            fs::Permissions::from_mode(0o600),
        )),
        None,
        "to change it as its owner",
    );
}

/// Whoever made a namespace has every capability in it, and those above it
/// by theirs; a namespace in it belongs to it.
fn nested() {
    isolated(|| {
        log_in(1000, 100, &[]);
        let (ours, theirs) = turns();
        let child = sys::spawn(|| {
            must(unshare(CLONE_NEWUSER), "unshare");
            theirs.pass();
            must(unshare(CLONE_NEWUSER), "one in it");
            let file = fs::File::open("/proc/self/ns/user").expect("the namespace");
            let ask = |what| call(Sys::ioctl, [file.as_raw_fd() as u64, what, 0]);
            expect(ask(NS_GET_NSTYPE), Ok(CLONE_NEWUSER), "the kind");
            expect(ask(NS_GET_PARENT), Err(EPERM), "the way up");
            theirs.pass();
            0
        });
        ours.take();
        let process = child.to_string();
        must(put(&process, "setgroups", "deny"), "deny");
        must(put(&process, "uid_map", "10 1000 1"), "uid_map");
        must(put(&process, "gid_map", "10 100 1"), "gid_map");
        ours.pass();
        // It has no name for the child's ids, and may enter it all the same.
        let file = fs::File::open(format!("/proc/{process}/ns/user"));
        let file = must(file, "the namespace");
        let mut owner = 0u32;
        let ask = |what, to| call(Sys::ioctl, [file.as_raw_fd() as u64, what, to]);
        must(ask(NS_GET_OWNER_UID, &raw mut owner as u64), "the owner");
        expect(owner, 1000, "the owner");
        let middle = must(ask(NS_GET_PARENT, 0), "the one between");
        let outer = call(Sys::ioctl, [middle, NS_GET_PARENT, 0]);
        let outer = format!("/proc/self/fd/{}", must(outer, "its own"));
        let outer = fs::read_link(outer).expect("a link");
        expect(
            outer.to_str() == Some(&namespace("self", "user")),
            true,
            "two up",
        );
        must(call(Sys::setns, [middle, CLONE_NEWUSER]), "setns");
        expect(ids(), (10, 10), "ids inside");
        expect(Identity::own().effective, all_caps(), "capabilities");
        ours.give();
        expect(sys::wait(child), 0, "the child");
    });
}

/// Whoever made a namespace enters it and those it owns in one call, and
/// the latter only with it or after it.
fn together() {
    isolated(|| {
        log_in(1000, 100, &[]);
        let (ours, theirs) = turns();
        let kinds = CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWNET;
        let child = sys::spawn(|| {
            must(unshare(CLONE_NEWUSER | kinds), "unshare");
            map_to_root(1000, 100);
            let name = text("theirs");
            must(call(Sys::sethostname, [at(&name), 6]), "sethostname");
            theirs.pass();
            0
        });
        ours.take();
        let pidfd = must(call(Sys::pidfd_open, [child as u64, 0]), "pidfd_open");
        let enter = |kinds| call(Sys::setns, [pidfd, kinds]);
        let own = namespace("self", "uts");
        expect(enter(kinds), Err(EPERM), "those it owns alone");
        expect(
            enter(CLONE_NEWUSER | CLONE_NEWPID),
            Err(EPERM),
            "with one the host owns",
        );
        expect(ids(), (1000, 100), "ids after a refusal");
        expect(namespace("self", "uts"), own, "a namespace after a refusal");
        must(enter(CLONE_NEWUSER | kinds), "setns");
        expect(ids(), (0, 0), "ids inside");
        for kind in ["user", "mnt", "uts", "net"] {
            let theirs = namespace(&child.to_string(), kind);
            expect(namespace("self", kind), theirs, kind);
        }
        let name = must(fs::read_to_string("/proc/sys/kernel/hostname"), "a name");
        expect(&*name, "theirs\n", "the host name");
        ours.give();
        expect(sys::wait(child), 0, "the child");
    });
}

/// One call goes into a user namespace and into others that belong to the
/// host, for who has the right to both where it comes from.
fn together_with_the_hosts() {
    let (ours, theirs) = turns();
    let child = sys::spawn(|| {
        must(unshare(CLONE_NEWNS | CLONE_NEWUTS), "unshare");
        must(unshare(CLONE_NEWUSER), "unshare");
        theirs.pass();
        0
    });
    ours.take();
    let process = child.to_string();
    must(put(&process, "uid_map", "0 0 1"), "uid_map");
    let pidfd = must(call(Sys::pidfd_open, [child as u64, 0]), "pidfd_open");
    let enter = |kinds| call(Sys::setns, [pidfd, kinds]);
    let kinds = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS;
    isolated(|| {
        must(enter(kinds), "setns");
        for kind in ["user", "mnt", "uts"] {
            expect(namespace("self", kind), namespace(&process, kind), kind);
        }
    });
    // What it is to be inside does not count. The owner of a user namespace
    // may do everything in it, so this is another user.
    isolated(|| {
        let kept = all_caps() & !cap(CAP_SYS_CHROOT);
        become_user_with(USER, GROUP, &[], kept);
        expect(enter(kinds), Err(EPERM), "without CAP_SYS_CHROOT");
        must(enter(CLONE_NEWUSER | CLONE_NEWUTS), "without the mounts");
    });
    ours.give();
    expect(sys::wait(child), 0, "the child");
}

/// A namespace is for a process of one thread that has its places to
/// itself.
fn refused() {
    let clone = |flags: u64| call(Sys::clone, [flags | sys::SIGCHLD as u64, 0, 0, 0, 0]);
    expect(
        clone(CLONE_NEWUSER | CLONE_FS),
        Err(EINVAL),
        "shared places",
    );
    let thread = CLONE_NEWUSER | CLONE_VM | 0x800 | 0x1_0000;
    expect(clone(thread), Err(EINVAL), "a thread in another");
    isolated(|| {
        let other = std::thread::spawn(|| loop {
            std::thread::park();
        });
        expect(unshare(CLONE_NEWUSER), Err(EINVAL), "with two threads");
        drop(other);
    });
    isolated(|| {
        let inside = text(HERE);
        must(call(Sys::chroot, [at(&inside)]), "chroot");
        expect(unshare(CLONE_NEWUSER), Err(EPERM), "under another root");
    });
    isolated(|| {
        for level in 1..=33 {
            must(unshare(CLONE_NEWUSER), &format!("level {level}"));
            map_to_root(0, 0);
        }
        expect(unshare(CLONE_NEWUSER), Err(ENOSPC), "too deep");
    });
}

/// Settings that take `CAP_SYS_ADMIN` outside every namespace. Linux has some
/// of them.
const ADMINISTRATOR: &[&str] = &[
    "/proc/sys/kernel/dmesg_restrict",
    "/proc/sys/kernel/epitaph_trial",
    "/proc/sys/kernel/epitaph_watchdog",
];

/// Each user of a namespace may make as many as its administrator says.
fn limits() {
    let limit = |kind: &str| format!("/proc/sys/user/max_{kind}_namespaces");
    let root = || {
        must(unshare(CLONE_NEWUSER), "unshare");
        map_to_root(0, 0);
    };
    isolated(|| {
        root();
        let all = ["cgroup", "ipc", "mnt", "net", "pid", "time", "user", "uts"];
        for kind in all {
            let says = must(fs::read_to_string(limit(kind)), kind);
            expect(&*says, "2147483647\n", kind);
        }
        must(fs::write(limit("user"), "2"), "a limit");
        expect(
            errno(fs::write(limit("user"), "-1")),
            Some(EINVAL),
            "a negative one",
        );
        // Linux gives one back some time after its last process is gone.
        let child = sys::spawn(|| unshare(CLONE_NEWUSER).err().unwrap_or(0));
        expect(sys::wait(child), 0, "one within the limit");
        must(fs::write(limit("mnt"), "0"), "a limit");
        expect(unshare(CLONE_NEWNS), Err(ENOSPC), "one past the limit");
        root();
        expect(unshare(CLONE_NEWNS), Err(ENOSPC), "one past that above");
    });
    expect(
        &*must(fs::read_to_string(limit("user")), "a limit") != "2\n",
        true,
        "outside",
    );
    isolated(|| {
        // The capabilities of another user change no setting of the host's.
        become_user_with(1000, 100, &[], all_caps());
        for setting in ["/proc/sys/vm/overcommit_memory"]
            .iter()
            .chain(ADMINISTRATOR)
        {
            if fs::exists(setting).unwrap_or(false) {
                expect(errno(fs::write(setting, "0")), Some(EACCES), setting);
            }
        }
        must(
            fs::write(limit("user"), "100000"),
            "a limit, with the capability",
        );
    });
    isolated(|| {
        // Nor does its root, even as the user who is root outside.
        root();
        for setting in ADMINISTRATOR {
            if fs::exists(setting).unwrap_or(false) {
                expect(errno(fs::write(setting, "0")), Some(EPERM), setting);
            }
        }
    });
}

fn main() {
    report_if_asked();
    must(fs::create_dir_all(HERE), "mkdir");
    must(
        mount("tmpfs", HERE, "tmpfs", MS_NOSUID),
        "a place for the test",
    );
    let world = |mode| fs::Permissions::from_mode(mode);
    for (name, mode) in [("own_dir", 0o777), ("shared", 0o777), ("sticky", 0o1777)] {
        must(fs::create_dir(path(name)), name);
        must(fs::set_permissions(path(name), world(mode)), name);
    }
    for (name, owner) in [
        ("secret", (0, 0)),
        ("half", (1000, 55)),
        ("sticky/root", (0, 0)),
    ] {
        must(fs::write(path(name), "x"), name);
        must(fs::set_permissions(path(name), world(0o060)), name);
        must(chown(path(name), Some(owner.0), Some(owner.1)), name);
    }
    install(&path("setuid"), 0, 0, 0o4755);
    alone();
    mapped();
    nested();
    together();
    together_with_the_hosts();
    refused();
    limits();
    must(umount(HERE, MNT_DETACH), "umount");
    let _ = fs::remove_dir(HERE);
}
