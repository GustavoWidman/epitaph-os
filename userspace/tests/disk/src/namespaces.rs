//! Has programs go on in namespaces of their own under one kernel after
//! another: as somebody else in a user namespace, in one within another, under
//! names of the machine that nobody else sees, among mounts and in networks of
//! their own. Each looks itself whether it may do what it could before and
//! nothing else. The first process looks whether the kernel says the same of
//! all of them, and starts the next one.

use std::ffi::{CStr, OsString};
use std::fs::{self, File};
use std::io;
use std::iter;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{chown, FileExt, MetadataExt};
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

use cases::identity::{expect, isolated, must, PR_GET_DUMPABLE, PR_SET_DUMPABLE};
use cases::keys::{add, ctl, data, join, one, two, GET_KEYRING_ID, LINK, SESSION, SETPERM, USER};
use cases::namespaces::{
    get, listns, mount_at, mounts_of, namespace, pivot_root, put, turns, unshare, CLONE_NEWNET,
    CLONE_NEWNS, CLONE_NEWTIME, CLONE_NEWUSER, CLONE_NEWUTS, MS_PRIVATE, MS_REC,
};
use cases::net::SOCK_STREAM;
use cases::pty;
use cases::raw::*;
use cases::supervise::PATIENCE;
use cases::sys::{self, Pid};
use cases::unix::{pair, receive_files, send_files};
use disk::clocks;
use disk::next::{self, say, Next};
use disk::stay::{
    self, compare, make, mount, unmount, Child, BIND, NODEV, NOEXEC, NOSUID, SHARED, SLAVE,
};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// What the first process gives this program that nobody may look into.
const GUARDED: &CStr = c"guarded";
const NS_GET_USERNS: u64 = 0xb701;
const NS_GET_PARENT: u64 = 0xb702;
const NS_GET_NSTYPE: u64 = 0xb703;
const NS_GET_OWNER_UID: u64 = 0xb704;
const NAME: &str = "/proc/sys/kernel/hostname";
const DOMAIN: &str = "/proc/sys/kernel/domainname";
const AT_EMPTY_PATH: u64 = 0x1000;
/// What the first process mounts goes from here to where children have a copy of
/// it that takes part.
const SHARED_PLACE: &str = "/shared";
/// How an id without a name shows.
const NOBODY: u32 = 65534;
/// The abstract name of a socket in each network.
const NAME_OF_ALL: &str = "in each network";
/// For `setresuid`: the id that there is.
const KEEP: u64 = u32::MAX as u64;

fn main() -> ! {
    if std::env::args().nth(1).as_deref() == GUARDED.to_str().ok() {
        stay::answer(guarded());
    }
    let next = Next::on_disk();
    stay::begin();
    let bare = NOSUID | NODEV | NOEXEC;
    mount("devtmpfs", "/dev", "devtmpfs", NOSUID, "");
    mount("proc", "/proc", "proc", bare, "");
    mount("tmpfs", "/tmp", "tmpfs", NOSUID | NODEV, "mode=1777");
    make(SHARED_PLACE);
    mount("shared", SHARED_PLACE, "tmpfs", 0, "");
    mount("none", SHARED_PLACE, "", SHARED, "");
    mount_for_all(0);
    let children = children();
    let mut last = youngest();
    let mut login = new_login();
    for number in 1..=KERNELS {
        next.load(number);
        // What it is called, for those without a name of their own.
        must(fs::write(NAME, format!("machine {number}")), NAME);
        let before = describe(&children);
        expect(next::reboot(), Ok(0), "starting the next kernel");
        next::look_at_count(number);
        compare(&before, &describe(&children));
        let youngest = youngest();
        expect(youngest > last, true, "a number that no other had");
        last = youngest;
        let session = new_login();
        expect(session, login + 1, "the next number of a login");
        login = session;
        mount_for_all(number);
        children.iter().for_each(Child::look);
        say(&format!("namespaces are kept under kernel {number}"));
    }
    children.into_iter().for_each(Child::end);
    say(&format!(
        "programs kept their namespaces under {KERNELS} kernels"
    ));
    loop {
        thread::park();
    }
}

fn children() -> Vec<Child> {
    let names = Child::new("with names of its own", names);
    let shared_names = names.pid;
    let with_mounts = Child::new("with mounts of its own", mounts);
    let shared = with_mounts.pid;
    vec![
        Child::new("that is another user outside", mapped),
        Child::new("that has no name yet", without_maps),
        Child::new("that may not change its groups", denied),
        Child::new("with a limit", limited),
        Child::new("with keys", with_keys),
        Child::new("with a terminal", with_a_terminal),
        Child::new("that nobody may look into", || {
            enter("0 200000 1000\n");
            // The next program blocks the same signals.
            let own = [c"/proc/self/exe", GUARDED].map(|part| part.as_ptr() as u64);
            let args = [own[0], own[1], 0];
            let run = call(Sys::execve, [own[0], args.as_ptr() as u64, 0]);
            must(run, "itself");
            || {}
        }),
        names,
        Child::new("that joined those names", move || joined(shared_names)),
        Child::new("whose threads have different names", apart),
        // Those look at what the one before them did.
        with_mounts,
        Child::new("that joined those mounts", move || joined_mounts(shared)),
        Child::new("that only hears of mounts", hears),
        Child::new("with a root of its own", with_root),
        Child::new("that is root among its mounts", master),
        Child::new("whose threads see different mounts", parted),
        Child::new("that keeps what nobody is in", keeps),
        Child::new("with mounts that show namespaces", shows),
        Child::new("with networks of its own", networks),
        Child::new("whose clocks are ahead", clocks::ahead),
        Child::new("whose children have other clocks", clocks::for_children),
        Child::new("that moved its vDSO", clocks::with_a_moved_vdso),
    ]
}

/// The number of the audit session of a login just now.
fn new_login() -> u32 {
    let (here, there) = turns();
    let child = sys::spawn(|| {
        must(fs::write("/proc/self/loginuid", "0"), "a login");
        there.pass();
        0
    });
    here.take();
    let path = format!("/proc/{child}/sessionid");
    let session = must(fs::read_to_string(&path), &path);
    here.give();
    expect(sys::exit_code(sys::wait(child)), Some(0), "its end");
    must(session.parse(), &path)
}

/// The number of a namespace that is made just now.
fn youngest() -> u64 {
    let (here, there) = turns();
    let child = sys::spawn(|| {
        must(unshare(CLONE_NEWUTS), "other names");
        there.pass();
        0
    });
    here.take();
    let number = must(fs::metadata(format!("/proc/{child}/ns/uts")), "it").ino();
    here.give();
    expect(sys::exit_code(sys::wait(child)), Some(0), "its end");
    number
}

/// What the kernel says of the namespaces of all children, and of itself.
fn describe(children: &[Child]) -> Vec<(String, String)> {
    let kinds = CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWTIME;
    let listed = must(listns(0, kinds, 0, 1000), "listns");
    let mut all = vec![
        (
            "the user, UTS and time namespaces".into(),
            format!("{listed:?}"),
        ),
        (NAME.to_string(), must(fs::read_to_string(NAME), NAME)),
        (DOMAIN.to_string(), must(fs::read_to_string(DOMAIN), DOMAIN)),
    ];
    for child in children {
        let pid = child.pid.to_string();
        for file in ["uid_map", "gid_map", "setgroups"] {
            all.push((format!("{file} of the one {}", child.name), get(&pid, file)));
        }
        let status = get(&pid, "status");
        let of_users = ["Uid", "Gid", "Groups", "Cap"];
        let lines = status
            .lines()
            .filter(|line| of_users.iter().any(|name| line.starts_with(name)));
        let lines: Vec<&str> = lines.collect();
        all.push((
            format!("the ids of the one {}", child.name),
            lines.join("\n"),
        ));
        // The user whom it takes to look into the memory.
        let owner = must(fs::metadata(format!("/proc/{pid}/maps")), "maps");
        let about = format!("{} {}", owner.uid(), owner.gid());
        all.push((format!("who has the one {}", child.name), about));
        for thread in must(fs::read_dir(format!("/proc/{pid}/task")), "its threads") {
            let thread = must(thread, "a thread").path();
            let mut text = String::new();
            for kind in ["user", "uts", "mnt", "time", "time_for_children"] {
                let link = thread.join("ns").join(kind);
                text += &format!("{kind}: {}\n", around(&link.to_string_lossy()));
            }
            all.push((format!("the namespaces of {}", thread.display()), text));
            all.extend(tables(&thread));
        }
    }
    let own = tables(Path::new("/proc/self"));
    // Or nobody would see that they get lost.
    let is_there = |what: &str| all.iter().chain(&own).any(|(_, text)| text.contains(what));
    let related = [" shared:", " master:"].map(is_there);
    expect(related, [true; 2], "groups of mounts");
    all.extend(own);
    all
}

/// The mounts that the process or thread of this `directory` sees, line by line,
/// with the numbers of their groups.
fn tables(directory: &Path) -> [(String, String); 2] {
    ["mountinfo", "mounts"].map(|name| {
        let table = directory.join(name);
        let text = must(fs::read_to_string(&table), name);
        (table.display().to_string(), text)
    })
}

/// The namespace that `path` names, and the user namespaces around it with their
/// owners.
fn around(path: &str) -> String {
    owners(must(File::open(path), path).into())
}

/// The same of the one whose file this is.
fn owners(mut at: OwnedFd) -> String {
    let mut text = String::new();
    let mut ask = NS_GET_USERNS;
    loop {
        let file = must(
            File::from(must(at.try_clone(), "a copy")).metadata(),
            "a file",
        );
        let mut owner = 0u32;
        let fd = at.as_raw_fd() as u64;
        // Only a user namespace has one.
        let own = call(Sys::ioctl, [fd, NS_GET_OWNER_UID, &raw mut owner as u64]);
        let owner = own.map(|_| std::hint::black_box(owner));
        text += &format!("{} {owner:?} ", file.ino());
        // SAFETY: the descriptor is nobody else's.
        at = match call(Sys::ioctl, [fd, ask]) {
            Ok(next) => unsafe { OwnedFd::from_raw_fd(next as i32) },
            Err(why) => return format!("{text}{why}"),
        };
        ask = NS_GET_PARENT;
    }
}

/// Makes a user namespace with these `maps` of users and groups, and is its root.
fn enter(maps: &str) {
    let own = std::process::id().to_string();
    let (here, there) = turns();
    // One that stays outside.
    let writer = sys::spawn(|| {
        there.take();
        must(put(&own, "gid_map", maps), "gid_map");
        must(put(&own, "uid_map", maps), "uid_map");
        0
    });
    must(unshare(CLONE_NEWUSER), "a user namespace");
    here.give();
    expect(sys::exit_code(sys::wait(writer)), Some(0), "the maps");
    must(call(Sys::setgroups, [0, 0]), "setgroups");
    must(call(Sys::setresgid, [0, 0, 0]), "setresgid");
    // Its real user stays that of the first process, or it could not answer it.
    must(call(Sys::setresuid, [KEEP, 0, 0]), "setresuid");
}

fn ids() -> [u32; 2] {
    [Sys::geteuid, Sys::getgid].map(|which| must(call(which, []), "an id") as u32)
}

/// Is root there, and nobody in particular outside.
fn mapped() -> impl FnMut() {
    enter("0 100000 1000\n5000 1 1\n");
    let path = "/tmp/of-another";
    let file = must(File::create(path), path);
    move || {
        expect(ids(), [0, 0], "who it is");
        for (user, group) in [(7, 9), (5000, 5000), (0, 0)] {
            must(chown(path, Some(user), Some(group)), "chown");
            let seen = must(file.metadata(), path);
            expect([seen.uid(), seen.gid()], [user, group], "the owner");
        }
        let unknown = chown(path, Some(1000), None);
        expect(errno(unknown), Some(EINVAL), "an id without a name");
        let root = must(fs::metadata("/proc/1/maps"), "that of the first");
        expect(root.uid(), NOBODY, "root of the machine");
        expect(errno(fs::write(NAME, "x")), Some(EACCES), "another's names");
        isolated(|| {
            must(unshare(CLONE_NEWUTS), "names of its own");
            must(call(Sys::sethostname, [c"in".as_ptr() as u64, 2]), "a name");
            expect(name(), "in".to_string(), "it");
        });
        // Whoever goes one further is this one's, and has its files in `/proc`
        // once it may be dumped again, which ends with a change of the user.
        isolated(|| {
            must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "PR_SET_DUMPABLE");
            enter("0 10 5\n");
            expect(ids(), [0, 0], "in the next one");
            expect(get("self", "uid_map"), "0 10 5\n".into(), "its map");
        });
    }
}

fn errno<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|error| error.raw_os_error())
}

fn name() -> String {
    must(fs::read_to_string(NAME), NAME).trim_end().to_string()
}

/// Gets its maps under the third kernel.
fn without_maps() -> impl FnMut() {
    must(unshare(CLONE_NEWUSER), "a user namespace");
    let mut round = 0;
    move || {
        let known = round >= 3;
        let id = if known { 0 } else { NOBODY };
        expect(ids(), [id, id], "who it is");
        let map = if known { "0 0 1\n" } else { "" };
        expect(get("self", "uid_map"), map.into(), "its map");
        round += 1;
        if round == 3 {
            must(put("self", "setgroups", "deny"), "setgroups");
            must(put("self", "gid_map", "0 0 1"), "gid_map");
            must(put("self", "uid_map", "0 0 1"), "uid_map");
        } else if round > 3 {
            let again = put("self", "uid_map", "0 0 1");
            expect(again, Err(EPERM), "a second map");
        }
    }
}

fn denied() -> impl FnMut() {
    must(unshare(CLONE_NEWUSER), "a user namespace");
    must(put("self", "setgroups", "deny"), "setgroups");
    must(put("self", "gid_map", "0 0 1"), "gid_map");
    move || {
        expect(get("self", "setgroups"), "deny\n".into(), "its answer");
        expect(put("self", "setgroups", "allow"), Err(EPERM), "another");
        expect(call(Sys::setgroups, [0, 0]), Err(EPERM), "setgroups");
    }
}

/// May have one namespace with names, and has it.
fn limited() -> impl FnMut() {
    const LIMIT: &str = "/proc/sys/user/max_uts_namespaces";
    enter("0 300000 10\n");
    must(fs::write(LIMIT, "1"), LIMIT);
    must(unshare(CLONE_NEWUTS), "the first");
    move || {
        expect(must(fs::read_to_string(LIMIT), LIMIT), "1\n".into(), LIMIT);
        isolated(|| expect(unshare(CLONE_NEWUTS), Err(ENOSPC), "a second"));
        // It counts for its user alone.
        isolated(|| {
            must(call(Sys::setresuid, [3, 3, 3]), "setresuid");
            must(unshare(CLONE_NEWUSER), "one of somebody else");
            must(unshare(CLONE_NEWUTS), "names of somebody else");
        });
    }
}

/// Has a user's keyring in its namespace, and a session with a name that nobody
/// finds in another one.
fn with_keys() -> impl FnMut() {
    enter("0 400000 1000\n5000 0 1\n");
    // A session is the real user's, and only a user of the namespace is found.
    must(call(Sys::setresuid, [0, KEEP, KEEP]), "its own user");
    let session = must(join("box"), "a session");
    must(ctl(SETPERM, [session.into(), 0x3f1b_0000, 0, 0]), "setperm");
    must(call(Sys::setresuid, [5000, KEEP, KEEP]), "the first one's");
    let user = must(one(GET_KEYRING_ID, USER), "a user's keyring");
    let key = must(add("user", "token", "inside", USER), "add_key");
    must(two(LINK, USER, SESSION), "link");
    move || {
        expect(one(GET_KEYRING_ID, USER), Ok(user), "the user's keyring");
        expect(data(key).as_deref(), Ok("inside"), "its key");
        isolated(|| {
            must(join("another"), "another session");
            expect(join("box"), Ok(session), "the first one by its name");
        });
        isolated(|| {
            must(unshare(CLONE_NEWUSER), "a user namespace");
            let other = must(join("box"), "a session of that name");
            expect(other == session, false, "the one outside");
        });
    }
}

/// Has a terminal open that it opened itself, and so may give it more names.
fn with_a_terminal() -> impl FnMut() {
    const OWN: &str = "/dev/own";
    const LINE: &str = "/dev/own/line";
    const CHARACTER: u64 = 0o020_600;
    const CONSOLE: u64 = 5 << 8 | 1;
    must(fs::create_dir(OWN), OWN);
    let line = text(LINE);
    let make = [CWD, at(&line), CHARACTER, CONSOLE];
    must(call(Sys::mknodat, make), "mknodat");
    for path in [OWN, LINE] {
        must(chown(path, Some(500_000), Some(500_000)), path);
    }
    enter("0 500000 1000\n");
    let line = must(pty::open(LINE, pty::O_RDWR | pty::O_NOCTTY), LINE) as u64;
    let mut number = 0;
    move || {
        number += 1;
        let (none, name) = (text(""), text(&format!("{OWN}/{number}")));
        let link = [line, at(&none), CWD, at(&name), AT_EMPTY_PATH];
        must(call(Sys::linkat, link), "another name");
    }
}

/// What a program that nobody may look into does.
fn guarded() -> impl FnMut() {
    must(call(Sys::prctl, [PR_SET_DUMPABLE, 0]), "PR_SET_DUMPABLE");
    // The root of its namespace has it, not that of the machine.
    move || {
        expect(call(Sys::prctl, [PR_GET_DUMPABLE]), Ok(0), "dumpable");
        let maps = must(fs::metadata("/proc/self/maps"), "maps");
        expect([maps.uid(), maps.gid()], [0, 0], "who may look into it");
    }
}

fn set_name(round: u32) {
    must(fs::write(NAME, format!("own {round}")), NAME);
    must(fs::write(DOMAIN, format!("domain {round}")), DOMAIN);
}

/// Has another name whenever it looks.
fn names() -> impl FnMut() {
    must(unshare(CLONE_NEWUTS), "names of its own");
    set_name(0);
    let mut round = 0;
    move || {
        expect(name(), format!("own {round}"), "its name");
        let domain = must(fs::read_to_string(DOMAIN), DOMAIN);
        expect(domain, format!("domain {round}\n"), "its domain");
        round += 1;
        set_name(round);
    }
}

/// Finds the names that `other`, which looks before this one, has set last.
fn joined(other: Pid) -> impl FnMut() {
    let other = other.to_string();
    let path = format!("/proc/{other}/ns/uts");
    must(cases::namespaces::enter(&path, CLONE_NEWUTS), "setns");
    let mut round = 1;
    move || {
        expect(name(), format!("own {round}"), "the other's name");
        round += 1;
        let [own, others] = ["self", &other].map(|pid| namespace(pid, "uts"));
        expect(own, others, "its namespace");
    }
}

/// Its second thread has other names than the first one.
fn apart() -> impl FnMut() {
    let (asks, asked) = channel::<Sender<String>>();
    thread::spawn(move || {
        must(unshare(CLONE_NEWUTS), "names of a thread");
        must(fs::write(NAME, "a thread's"), NAME);
        for answer in asked {
            must(answer.send(name()), "an answer");
        }
    });
    let mut round = 0;
    move || {
        let (answer, answers) = channel();
        must(asks.send(answer), "a question");
        expect(
            must(answers.recv(), "an answer"),
            "a thread's".into(),
            "one",
        );
        // The first process sets it before each kernel.
        if round > 0 {
            expect(name(), format!("machine {round}"), "that of the machine");
        }
        round += 1;
    }
}

/// The one of the first process under kernel `number`.
fn for_all(number: u32) -> String {
    format!("{SHARED_PLACE}/{number}")
}

fn mount_for_all(number: u32) {
    let place = for_all(number);
    make(&place);
    mount("for all", &place, "tmpfs", 0, "size=64k");
    must(fs::write(format!("{place}/file"), &place), &place);
}

/// Finds what the first process has mounted before each round, through whatever
/// `prefix` leads there.
fn look_for_shared(prefix: &str, round: u32) {
    for number in 0..=round {
        let place = for_all(number);
        let file = must(fs::read_to_string(format!("{prefix}{place}/file")), &place);
        expect(file, place, "what the first process has mounted");
    }
}

fn is_mounted(place: &str) -> bool {
    mount_at(place).is_some()
}

/// Has a copy of all mounts, of which one still takes part, and mounts what goes
/// to the others and what stays. A thread sleeps in `poll` until something does.
fn mounts() -> impl FnMut() {
    must(unshare(CLONE_NEWNS), "mounts of its own");
    make("/tmp/own");
    mount("own", "/tmp/own", "tmpfs", 0, "");
    // It shows a directory of a filesystem whose files the kernel makes itself.
    make("/tmp/debug");
    make("/tmp/crashes");
    mount("debugfs", "/tmp/debug", "debugfs", 0, "");
    let directory = "/tmp/debug/provoke-crash";
    mount(directory, "/tmp/crashes", "", BIND, "");
    let crashes = "/tmp/crashes/DIRECT";
    let opened = must(File::open(crashes), crashes);
    let watched = watch_mounts();
    let mut round = 0;
    move || {
        look_for_shared("", round);
        let mut start = [0; 9];
        for file in [&opened, &must(File::open(crashes), crashes)] {
            must(file.read_exact_at(&mut start, 0), crashes);
            expect(&start, b"Available", "the start of it");
        }
        for older in 0..round {
            let place = format!("/tmp/own/{older}");
            expect(must(fs::read_to_string(&place), &place), place, "its file");
        }
        let place = format!("/tmp/own/{round}");
        must(fs::write(&place, &place), &place);
        let from_here = format!("{SHARED_PLACE}/from-here-{round}");
        make(&from_here);
        // What others have mounted meanwhile.
        while watched.try_recv().is_ok() {}
        mount("from here", &from_here, "tmpfs", 0, "size=64k");
        must(watched.recv_timeout(PATIENCE), "that the thread wakes");
        round += 1;
    }
}

/// Tells of each time that `poll` does so of the mounts.
fn watch_mounts() -> Receiver<()> {
    const POLLPRI: i16 = 2;
    let (tells, told) = channel();
    let (begins, begun) = channel();
    thread::spawn(move || {
        const TABLE: &str = "/proc/thread-self/mountinfo";
        let table = must(File::open(TABLE), TABLE);
        must(begins.send(()), "that it looks");
        loop {
            let events = must(cases::net::poll_one(&table, POLLPRI, -1), "poll");
            expect(events & POLLPRI, POLLPRI, "what it wakes for");
            must(tells.send(()), "a change");
        }
    });
    must(begun.recv(), "the thread");
    told
}

/// Finds what `other`, which looks before this one, has mounted for itself.
fn joined_mounts(other: Pid) -> impl FnMut() {
    let path = format!("/proc/{other}/ns/mnt");
    must(cases::namespaces::enter(&path, CLONE_NEWNS), "setns");
    let mut round = 0;
    move || {
        for number in 0..=round {
            let place = format!("/tmp/own/{number}");
            expect(must(fs::read_to_string(&place), &place), place, "its file");
        }
        let place = "/tmp/own/below";
        make(place);
        mount("below", place, "tmpfs", 0, "");
        let own = |pid: &str| mounts_of(pid).iter().any(|mount| mount.at == place);
        expect(own(&other.to_string()), true, "that the other has it, too");
        expect(own("1"), false, "that the first process has it");
        must(unmount(place, 0), place);
        round += 1;
    }
}

/// Gets what others mount, and gives them nothing.
fn hears() -> impl FnMut() {
    must(unshare(CLONE_NEWNS), "mounts of its own");
    mount("none", "/", "", SLAVE | MS_REC, "");
    let mut round = 0;
    move || {
        look_for_shared("", round);
        let from_other = format!("{SHARED_PLACE}/from-here-{round}");
        expect(is_mounted(&from_other), true, "one of another namespace");
        let place = format!("{SHARED_PLACE}/quiet");
        make(&place);
        mount("quiet", &place, "tmpfs", 0, "");
        let is_there = mounts_of("1").iter().any(|mount| mount.at == place);
        expect(is_there, false, "that the first process has it");
        must(unmount(&place, 0), &place);
        round += 1;
    }
}

/// Has let go of the root of the machine as a container does.
fn with_root() -> impl FnMut() {
    const NEW: &str = "/tmp/root";
    must(unshare(CLONE_NEWNS), "mounts of its own");
    mount("none", "/", "", MS_PRIVATE | MS_REC, "");
    make(NEW);
    mount("root", NEW, "tmpfs", 0, "");
    for name in ["old", "shared", "proc"] {
        make(&format!("{NEW}/{name}"));
    }
    mount(SHARED_PLACE, &format!("{NEW}/shared"), "", BIND, "");
    mount("proc", &format!("{NEW}/proc"), "proc", 0, "");
    must(pivot_root(NEW, &format!("{NEW}/old")), "pivot_root");
    must(std::env::set_current_dir("/"), "chdir");
    must(unmount("/old", stay::DETACH), "the old root");
    let mut round = 0;
    move || {
        expect(fs::exists("/libexec").ok(), Some(false), "the old root");
        let mounts: Vec<String> = mounts_of("self").into_iter().map(|own| own.at).collect();
        expect(
            mounts,
            ["/", "/shared", "/proc"].map(String::from).to_vec(),
            "its mounts",
        );
        // It is no longer the one that takes part.
        expect(
            stay::names("/shared").contains(&OsString::from("0")),
            true,
            "a file",
        );
        for older in 0..round {
            expect(fs::exists(format!("/{older}")).ok(), Some(true), "its file");
        }
        must(fs::write(format!("/{round}"), ""), "a new file");
        round += 1;
    }
}

/// May do what it wants with its own mounts, and nothing with those that came
/// from a namespace with more rights.
fn master() -> impl FnMut() {
    const OWN: &str = "/tmp/its";
    const READ_ONLY: &str = "/tmp/read-only";
    for place in [OWN, READ_ONLY] {
        make(place);
    }
    must(unshare(CLONE_NEWNS), "mounts to hand on");
    mount("none", "/", "", MS_PRIVATE | MS_REC, "");
    mount("read-only", READ_ONLY, "tmpfs", stay::RDONLY | NOSUID, "");
    enter("0 400000 1000\n");
    must(unshare(CLONE_NEWNS), "mounts of its own");
    mount("its", OWN, "tmpfs", 0, "");
    let mut round = 0;
    move || {
        expect(unmount(READ_ONLY, 0), Err(EINVAL), "one that is locked");
        let flags = stay::REMOUNT | BIND;
        let writable = [c"none", c"/tmp/read-only", c""].map(|part| part.as_ptr() as u64);
        let [from, to, kind] = writable;
        let writable = call(Sys::mount, [from, to, kind, flags, 0]);
        expect(writable, Err(EPERM), "to write where it may not");
        let place = format!("{OWN}/{round}");
        must(File::create(&place), &place);
        must(chown(&place, Some(round), Some(7)), "chown");
        for older in 0..=round {
            let of = must(fs::metadata(format!("{OWN}/{older}")), "its file");
            expect([of.uid(), of.gid()], [older, 7], "its owner");
        }
        // Its filesystem belongs to its own user namespace, which may change it.
        mount("none", OWN, "", stay::REMOUNT | NODEV, "size=128k");
        make("/tmp/its/more");
        mount("more", "/tmp/its/more", "tmpfs", 0, "");
        must(unmount("/tmp/its/more", 0), "one more");
        round += 1;
    }
}

/// Has files of namespaces that nobody is in, one of them on its way through a
/// socket, and of some of the machine's.
fn keeps() -> impl FnMut() {
    const PLACE: &str = "/tmp/of-nobody";
    make(PLACE);
    let (here, there) = turns();
    let maker = sys::spawn(|| {
        enter("0 500000 1000\n");
        must(unshare(CLONE_NEWUTS | CLONE_NEWNS), "names and mounts");
        mount("of nobody", PLACE, "tmpfs", 0, "size=64k");
        there.pass();
        0
    });
    here.take();
    let of = |pid: Pid, kind: &str| {
        let path = format!("/proc/{pid}/ns/{kind}");
        OwnedFd::from(must(File::open(&path), &path))
    };
    let [users, names, mounts] = ["user", "uts", "mnt"].map(|kind| of(maker, kind));
    let others = ["user", "uts", "mnt", "net", "pid", "time"].map(|kind| of(1, kind));
    here.give();
    expect(sys::exit_code(sys::wait(maker)), Some(0), "its end");
    let [one, other] = pair(SOCK_STREAM);
    send_files(&one, b".", &[&mounts]);
    drop(mounts);
    let mut first = None;
    let mut round = 0;
    move || {
        let (_, _, files) = receive_files(&other, &mut [0], 24, 0);
        let own = [&users, &names, &files[0]];
        let all = own.into_iter().chain(&others).map(about);
        let all: Vec<_> = all.collect();
        expect(&all, first.get_or_insert_with(|| all.clone()), "its files");
        visit(own, PLACE, round);
        send_files(&one, b".", &[&files[0]]);
        round += 1;
    }
}

/// Has a child enter the namespaces `of`, where it finds what the one before it
/// left at `place` and in the name, and leaves more.
fn visit(of: [&OwnedFd; 3], place: &str, round: u32) {
    isolated(|| {
        for file in of {
            must(call(Sys::setns, [file.as_raw_fd() as u64, 0]), "setns");
        }
        must(call(Sys::setresgid, [0, 0, 0]), "setresgid");
        must(call(Sys::setresuid, [0, 0, 0]), "setresuid");
        for older in 0..round {
            let path = format!("{place}/{older}");
            let uid = must(fs::metadata(&path), &path).uid();
            expect(uid, 0, "whose file it is");
        }
        let path = format!("{place}/{round}");
        must(File::create(&path), &path);
        if round > 0 {
            expect(name(), format!("nobody's {round}"), "the name");
        }
        let next = format!("nobody's {}", round + 1);
        let args = [next.as_ptr() as u64, next.len() as u64];
        must(call(Sys::sethostname, args), "sethostname");
    });
    expect(fs::exists(format!("{place}/0")).ok(), Some(false), "a file");
}

/// Has mounts that show the namespaces of one that has ended, and nothing else
/// that keeps those.
fn shows() -> impl FnMut() {
    const PLACE: &str = "/tmp/shown";
    const WITHIN: &str = "/tmp/of-the-shown";
    const KINDS: [&str; 5] = ["user", "uts", "mnt", "net", "time_for_children"];
    let at = |kind: &str| format!("{PLACE}/{kind}");
    must(unshare(CLONE_NEWNS), "mounts of its own");
    mount("none", "/", "", MS_PRIVATE | MS_REC, "");
    make(PLACE);
    make(WITHIN);
    mount("shown", PLACE, "tmpfs", 0, "");
    let (here, there) = turns();
    let maker = sys::spawn(|| {
        enter("0 600000 1000\n");
        let kinds = CLONE_NEWUTS | CLONE_NEWNS | CLONE_NEWTIME;
        must(unshare(kinds), "names, mounts and clocks");
        mount("of the shown", WITHIN, "tmpfs", 0, "size=64k");
        there.pass();
        0
    });
    here.take();
    for kind in KINDS {
        must(File::create(at(kind)), kind);
        // The network is that of the machine.
        mount(&format!("/proc/{maker}/ns/{kind}"), &at(kind), "", BIND, "");
    }
    here.give();
    expect(sys::exit_code(sys::wait(maker)), Some(0), "its end");
    let open = move || KINDS.map(|kind| OwnedFd::from(must(File::open(at(kind)), kind)));
    let names = open()[1].try_clone();
    let names = must(names, "a copy");
    let describe = move |files: &[OwnedFd; 5]| {
        let shown = KINDS.map(|kind| {
            let of = must(fs::metadata(at(kind)), kind);
            (of.dev(), of.ino(), mount_at(&at(kind)).map(|at| at.part))
        });
        (files.each_ref().map(about), about(&names), shown)
    };
    let mut first = None;
    let mut round = 0;
    move || {
        let files = open();
        let all = describe(&files);
        expect(&all, first.get_or_insert_with(|| all.clone()), "its files");
        visit([&files[0], &files[1], &files[2]], WITHIN, round);
        round += 1;
    }
}

/// Is in a network namespace of its own, and has another that nobody is in: a
/// descriptor, a mount and a socket keep that. In both and in that of the
/// machine a socket has the same abstract name, by which each is found where it
/// was made. Two mounts of sysfs show the interfaces of its own.
fn networks() -> impl FnMut() {
    const SHOWN: &str = "/tmp/network";
    const DEVICES: [&str; 2] = ["/tmp/devices", "/tmp/devices-again"];
    let machine = File::open("/proc/self/ns/net").map(OwnedFd::from);
    let machine = must(machine, "that of the machine");
    must(unshare(CLONE_NEWNS), "mounts of its own");
    mount("none", "/", "", MS_PRIVATE | MS_REC, "");
    let made = || {
        must(unshare(CLONE_NEWNET), "a network");
        let own = File::open("/proc/self/ns/net").map(OwnedFd::from);
        (must(own, "its file"), must(bind(), "its socket"))
    };
    let of_machine = must(bind(), "a socket of the machine");
    let (kept, of_kept) = made();
    must(File::create(SHOWN), SHOWN);
    mount("/proc/self/ns/net", SHOWN, "", BIND, "");
    let (own, of_own) = made();
    for place in DEVICES {
        make(place);
        mount("devices", place, "sysfs", 0, "");
    }
    let all = [(machine, of_machine), (kept, of_kept), (own, of_own)];
    for (_, socket) in &all {
        must(socket.set_nonblocking(true), "a socket that never waits");
    }
    let describe = move || {
        let link = namespace("self", "net");
        let shown = must(fs::metadata(SHOWN), SHOWN);
        let devices = DEVICES.map(|place| {
            let at = format!("{place}/class/net");
            (must(fs::metadata(place), place).dev(), stay::names(&at))
        });
        (link, shown.ino(), devices)
    };
    let mut first = None;
    move || {
        let seen = describe();
        expect(
            &seen,
            first.get_or_insert_with(|| seen.clone()),
            "its networks",
        );
        for (place, (file, _)) in all.iter().enumerate() {
            // By the file in one's hand, and by the one that a mount shows.
            let shown = (place == 1).then(|| OwnedFd::from(must(File::open(SHOWN), SHOWN)));
            for file in iter::once(file).chain(&shown) {
                isolated(|| {
                    let enter = [file.as_raw_fd() as u64, CLONE_NEWNET];
                    must(call(Sys::setns, enter), "setns");
                    let why = bind().map(drop).map_err(|err| err.raw_os_error());
                    expect(why, Err(Some(EADDRINUSE)), "a name that is taken");
                    let name = SocketAddr::from_abstract_name(NAME_OF_ALL);
                    let socket = must(UnixDatagram::unbound(), "a socket");
                    let sent = socket.send_to_addr(&[place as u8], &must(name, "a name"));
                    must(sent, "a datagram");
                });
                for (at, (_, socket)) in all.iter().enumerate() {
                    let mut heard = [9];
                    let got = socket.recv(&mut heard).is_ok().then_some(heard[0]);
                    let wanted = (at == place).then_some(place as u8);
                    expect(got, wanted, "who hears of it");
                }
            }
        }
    }
}

/// A socket with the name that one has in each network.
fn bind() -> io::Result<UnixDatagram> {
    UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(NAME_OF_ALL)?)
}

/// What the kernel says of the namespace that `file` keeps, and of the file.
fn about(file: &OwnedFd) -> (u64, String, String) {
    let kind = call(Sys::ioctl, [file.as_raw_fd() as u64, NS_GET_NSTYPE]);
    let owners = owners(must(file.try_clone(), "a copy"));
    let path = format!("/proc/self/fdinfo/{}", file.as_raw_fd());
    let info = must(fs::read_to_string(&path), &path);
    (must(kind, "its kind"), owners, info)
}

/// Its second thread sees a mount that the first one does not.
fn parted() -> impl FnMut() {
    const PLACE: &str = "/tmp/of-a-thread";
    let (asks, asked) = channel::<Sender<bool>>();
    thread::spawn(move || {
        must(unshare(CLONE_NEWNS), "mounts of a thread");
        mount("none", "/", "", MS_PRIVATE | MS_REC, "");
        make(PLACE);
        mount("of a thread", PLACE, "tmpfs", 0, "");
        must(fs::write(format!("{PLACE}/file"), ""), PLACE);
        for answer in asked {
            let sees = fs::exists(format!("{PLACE}/file"));
            must(answer.send(sees.is_ok_and(|it| it)), "an answer");
        }
    });
    move || {
        let (answer, answers) = channel();
        must(asks.send(answer), "a question");
        expect(must(answers.recv(), "an answer"), true, "the thread's");
        expect(is_mounted(PLACE), false, "that the first thread has it");
    }
}
