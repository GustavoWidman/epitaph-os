//! Has programs go on in namespaces of their own under one kernel after another:
//! as somebody else in a user namespace, in one within another, and under names
//! of the machine that nobody else sees. Each looks itself whether it may do what
//! it could before and nothing else. The first process looks whether the kernel
//! says the same of all of them, and starts the next one.

use std::ffi::CStr;
use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{chown, MetadataExt};
use std::sync::mpsc::{channel, Sender};
use std::thread;

use cases::identity::{expect, isolated, must, PR_GET_DUMPABLE, PR_SET_DUMPABLE};
use cases::keys::{add, ctl, data, join, one, two, GET_KEYRING_ID, LINK, SESSION, SETPERM, USER};
use cases::namespaces::{get, listns, namespace, put, turns, unshare, CLONE_NEWUSER, CLONE_NEWUTS};
use cases::pty;
use cases::raw::*;
use cases::sys::{self, Pid};
use disk::next::{self, say, Next};
use disk::stay::{self, compare, mount, Child, NODEV, NOEXEC, NOSUID};

/// How many kernels they go on under.
const KERNELS: u32 = 6;
/// What the first process gives this program that nobody may look into.
const GUARDED: &CStr = c"guarded";
const NS_GET_USERNS: u64 = 0xb701;
const NS_GET_PARENT: u64 = 0xb702;
const NS_GET_OWNER_UID: u64 = 0xb704;
const NAME: &str = "/proc/sys/kernel/hostname";
const DOMAIN: &str = "/proc/sys/kernel/domainname";
const AT_EMPTY_PATH: u64 = 0x1000;
/// How an id without a name shows.
const NOBODY: u32 = 65534;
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
    let children = children();
    let mut last = youngest();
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
    let shared = names.pid;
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
        Child::new("that joined those names", move || joined(shared)),
        Child::new("whose threads have different names", apart),
    ]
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
    let kinds = CLONE_NEWUSER | CLONE_NEWUTS;
    let listed = must(listns(0, kinds, 0, 1000), "listns");
    let mut all = vec![
        ("the user and UTS namespaces".into(), format!("{listed:?}")),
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
            for kind in ["user", "uts"] {
                let link = thread.join("ns").join(kind);
                text += &format!("{kind}: {}\n", around(&link.to_string_lossy()));
            }
            all.push((format!("the namespaces of {}", thread.display()), text));
        }
    }
    all
}

/// The namespace that `path` names, and the user namespaces around it with their
/// owners.
fn around(path: &str) -> String {
    let mut at = OwnedFd::from(must(File::open(path), path));
    let mut text = String::new();
    let mut ask = NS_GET_USERNS;
    loop {
        let file = must(File::from(must(at.try_clone(), "a copy")).metadata(), path);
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
