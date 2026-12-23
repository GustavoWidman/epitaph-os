//! An indirect autofs: a daemon makes a name in it and mounts something there
//! once somebody goes to that name. The test is the daemon.

use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::time::{Duration, Instant};

use cases::autofs::*;
use cases::identity::{become_user, expect, must};
use cases::namespaces::{inside, umount, unshare, CLONE_NEWNS, MNT_DETACH};
use cases::raw::*;
use cases::supervise::{close, PATIENCE};
use cases::turns::is_epitaph;
use cases::{fail, skip, sys};

const HERE: &str = "/tmp/automount-names";

const O_WRONLY: u64 = 1;
const O_CREAT: u64 = 0o100;
const O_PATH: u64 = 0o10000000;

const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_REMOVEDIR: u64 = 0x200;
const AT_NO_AUTOMOUNT: u64 = 0x800;

const RESOLVE_NO_XDEV: u64 = 1;

/// The most requests of one user that Epitaph has a daemon work on.
const MOST_OF_USER: usize = 128;

fn path(name: &str) -> String {
    format!("{HERE}/{name}")
}

/// A call with the path to `name` as its argument `which`.
fn on<const N: usize>(name: &str, sys: Sys, which: usize, mut args: [u64; N]) -> Result<u64, i32> {
    let name = text(&path(name));
    args[which] = at(&name);
    call(sys, args)
}

fn stat(name: &str, flags: u64) -> Result<u64, i32> {
    let mut buffer = [0u64; 32];
    let args = [CWD, 0, buffer.as_mut_ptr() as u64, flags];
    on(name, Sys::newfstatat, 1, args)
}

fn statx(name: &str, flags: u64) -> Result<u64, i32> {
    let mut buffer = [0u64; 32];
    let args = [CWD, 0, flags, 0x7ff, buffer.as_mut_ptr() as u64];
    on(name, Sys::statx, 1, args)
}

fn open(name: &str, flags: u64) -> Result<u64, i32> {
    on(name, Sys::openat, 1, [CWD, 0, flags, 0o644])
}

fn mkdir(name: &str) -> Result<u64, i32> {
    on(name, Sys::mkdirat, 1, [CWD, 0, 0o755])
}

fn rmdir(name: &str) -> Result<u64, i32> {
    on(name, Sys::unlinkat, 1, [CWD, 0, AT_REMOVEDIR])
}

fn unlink(name: &str) -> Result<u64, i32> {
    on(name, Sys::unlinkat, 1, [CWD, 0, 0])
}

fn link_to(target: &str, name: &str) -> Result<u64, i32> {
    let target = text(target);
    on(name, Sys::symlinkat, 2, [at(&target), CWD, 0])
}

/// A call with two names, each in the directory of a descriptor.
fn two(sys: Sys, from: &str, to: &str) -> Result<u64, i32> {
    let (from, to) = (text(&path(from)), text(&path(to)));
    call(sys, [CWD, at(&from), CWD, at(&to), 0])
}

/// The names in a directory, in the order of a listing.
fn names(name: &str) -> Vec<String> {
    let entries = must(fs::read_dir(path(name)), "a directory");
    let name = |entry: fs::DirEntry| entry.file_name().to_string_lossy().into_owned();
    entries.map(|entry| name(must(entry, "an entry"))).collect()
}

/// Makes the directory that `request` is for, and mounts something there.
fn provide(request: &Request) {
    let name = format!("at/{}", request.name);
    match mkdir(&name) {
        Ok(_) | Err(EEXIST) => fill(&path(&name)),
        Err(errno) => fail(format!("the daemon's mkdir gives {errno}")),
    }
}

/// Takes away what is at `name`, and the name.
fn withdraw(name: &str) {
    let name = format!("at/{name}");
    must(umount(&path(&name), MNT_DETACH), "umount");
    must(rmdir(&name), "the daemon's rmdir");
}

/// Provides what `visitor` asks for until it is done. Returns the names, and
/// what the visitor got.
fn serve(autofs: &Autofs, visitor: Visitor) -> (Vec<String>, Result<(), i32>) {
    let deadline = Instant::now() + PATIENCE;
    let mut asked = Vec::new();
    loop {
        if let Some(result) = visitor.result() {
            return (asked, result);
        }
        if let Some(request) = autofs.request(Duration::from_millis(1)) {
            expect(request.kind, MISSING_NAME, "the kind of a request");
            provide(&request);
            autofs.ready(&request);
            asked.push(request.name);
        }
        if Instant::now() > deadline {
            fail("a visitor neither asks nor gets on");
        }
    }
}

type Make = fn() -> Result<u64, i32>;

/// What it is, whether it asks for the name, what it gets, and the call.
type Call = (&'static str, bool, Result<(), i32>, Make);

/// Has each of `calls` made by a visitor, and compares.
fn compare(autofs: &Autofs, calls: &[Call], clean: impl Fn()) {
    for (what, asks, result, call) in calls {
        for _ in 0..2 {
            let (asked, got) = serve(autofs, autofs.visitor(call));
            let asked: Vec<&str> = asked.iter().map(|name| &**name).collect();
            let wanted: &[&str] = if *asks { &["name"] } else { &[] };
            expect((&asked[..], got), (wanted, *result), what);
            if *asks {
                clean();
            }
        }
    }
}

/// Whoever looks for a name that is missing asks, whatever the call says of
/// mounts.
fn who_misses_a_name(autofs: &Autofs) {
    let calls: &[Call] = &[
        ("stat of the root", false, Ok(()), || stat("at", 0)),
        ("stat", true, Ok(()), || stat("at/name", 0)),
        ("lstat", true, Ok(()), || {
            stat("at/name", AT_SYMLINK_NOFOLLOW)
        }),
        ("statx without", true, Ok(()), || {
            statx("at/name", AT_NO_AUTOMOUNT)
        }),
        ("open", true, Ok(()), || open("at/name", 0)),
        ("O_PATH", true, Ok(()), || open("at/name", O_PATH)),
        ("access", true, Ok(()), || {
            on("at/name", Sys::faccessat2, 1, [CWD, 0, 4, 0])
        }),
        ("a file", true, Ok(()), || stat("at/name/file", 0)),
        ("no file", true, Err(ENOENT), || stat("at/name/none", 0)),
        ("a link", true, Ok(()), || stat("link/file", 0)),
        ("a program", true, Err(EACCES), || {
            on("at/name", Sys::execve, 0, [0, 0, 0])
        }),
        ("mkdir inside", true, Ok(()), || mkdir("at/name/new")),
        ("mkdir", false, Err(EACCES), || mkdir("at/name")),
        ("symlink", false, Err(EACCES), || link_to("x", "at/name")),
        ("mknod", false, Err(EACCES), || {
            on("at/name", Sys::mknodat, 1, [CWD, 0, 0o100644, 0])
        }),
        ("rmdir", false, Err(ENOENT), || rmdir("at/name")),
        ("unlink", false, Err(ENOENT), || unlink("at/name")),
        ("open to make it", false, Err(EACCES), || {
            open("at/name", O_CREAT | O_WRONLY)
        }),
        ("one mount", false, Err(EXDEV), || {
            let how = [0, 0, RESOLVE_NO_XDEV];
            let root = must(open("at", 0), "the root");
            let name = text("name");
            call(Sys::openat2, [root, at(&name), how.as_ptr() as u64, 24])
        }),
    ];
    compare(autofs, calls, || withdraw("name"));
    expect(names("at"), Vec::<String>::new(), "what is left");
}

/// A name that is there without a mount is as the root of a direct autofs.
fn who_wants_a_mount(autofs: &Autofs) {
    must(mkdir("at/name"), "the daemon's mkdir");
    let calls: &[Call] = &[
        ("a list", false, Ok(()), || match &names("at")[..] {
            [name] if name == "name" => Ok(0),
            _ => Err(EIO),
        }),
        ("stat", false, Ok(()), || stat("at/name", 0)),
        ("lstat", false, Ok(()), || {
            stat("at/name", AT_SYMLINK_NOFOLLOW)
        }),
        ("O_PATH", false, Ok(()), || open("at/name", O_PATH)),
        ("statx", true, Ok(()), || statx("at/name", 0)),
        ("statx without", false, Ok(()), || {
            statx("at/name", AT_NO_AUTOMOUNT)
        }),
        ("open", true, Ok(()), || open("at/name", 0)),
        ("open to make it", true, Err(EISDIR), || {
            open("at/name", O_CREAT | O_WRONLY)
        }),
        ("open of what is known", false, Err(ENOENT), || {
            let known = must(open("at/name", O_PATH), "the name");
            let here = text(".");
            call(Sys::openat, [known, at(&here), 0])
        }),
        ("a file", true, Ok(()), || stat("at/name/file", 0)),
        ("mkdir inside", true, Ok(()), || mkdir("at/name/new")),
        ("mkdir", false, Err(EEXIST), || mkdir("at/name")),
        ("rmdir", false, Err(EACCES), || rmdir("at/name")),
        ("rename", false, Err(EACCES), || {
            two(Sys::renameat2, "at/name", "at/other")
        }),
    ];
    compare(autofs, calls, || {
        must(umount(&path("at/name"), MNT_DETACH), "umount");
    });
    must(rmdir("at/name"), "the daemon's rmdir");
}

/// What the daemon makes instead of a mount is taken as it is.
fn no_mount_needed(autofs: &Autofs) {
    let answered = |make: fn(), call: Make, what: &str| {
        let visitor = autofs.visitor(call);
        let request = autofs.expect(MISSING_NAME, what);
        make();
        autofs.ready(&request);
        expect(visitor.finish(what), Ok(()), what);
        // It stays, and nobody asks again.
        for _ in 0..2 {
            expect(autofs.visitor(call).finish(what), Ok(()), what);
        }
        autofs.expect_none(what);
    };
    let other = path("other");
    must(fs::write(format!("{other}/file"), "other"), "a file");
    let make = || {
        must(link_to(&path("other"), "at/link"), "symlink");
    };
    answered(make, || stat("at/link/file", 0), "a symlink");
    let target = must(fs::read_link(path("at/link")), "readlink");
    expect(target.to_str(), Some(&*other), "where it leads");
    let link = must(fs::symlink_metadata(path("at/link")), "lstat");
    let shown = (link.mode(), link.size(), link.nlink());
    expect(shown, (0o120555, other.len() as u64, 1), "a symlink");

    let make = || {
        for name in ["at/tree", "at/tree/one", "at/tree/two"] {
            must(mkdir(name), name);
        }
    };
    let look = || match names("at/tree").len() {
        2 => stat("at/tree/one", 0),
        _ => Err(EIO),
    };
    answered(make, look, "directories");
    // Below the root nobody is asked.
    let missing = autofs.visitor(|| stat("at/tree/none", 0));
    expect(missing.finish("a name below"), Err(ENOENT), "a name below");
    autofs.expect_none("a name below");
    for name in ["at/tree/one", "at/tree/two", "at/tree"] {
        must(rmdir(name), name);
    }
    must(unlink("at/link"), "unlink");
}

/// The daemon alone makes names, of directories and symlinks.
fn who_makes_names(autofs: &Autofs) {
    let root = || must(fs::metadata(path("at")), "the root");
    expect(root().nlink(), 2, "the links of an empty root");
    must(
        fs::set_permissions(path("at"), fs::Permissions::from_mode(0o755)),
        "chmod",
    );
    must(on("at", Sys::fchownat, 1, [CWD, 0, 5, 6, 0]), "chown");
    must(mkdir("at/one"), "mkdir");
    must(mkdir("at/one/in"), "mkdir");
    must(link_to("one", "at/two"), "symlink");
    expect(root().nlink(), 3, "the links of the root");
    let one = must(fs::symlink_metadata(path("at/one")), "lstat");
    let shown = (one.mode(), one.uid(), one.gid(), one.nlink());
    expect(shown, (0o40755, 5, 6, 3), "a directory");
    expect(one.dev() as u32, autofs.dev, "the device of a directory");
    let mut listed = names("at");
    listed.sort();
    expect(listed.join(" "), "one two".into(), "a list");
    expect(mkdir("at/one"), Err(EEXIST), "mkdir again");
    expect(rmdir("at/one"), Err(ENOTEMPTY), "rmdir of a full one");
    expect(rmdir("at/two"), Err(ENOTDIR), "rmdir of a symlink");
    expect(unlink("at/one"), Err(EISDIR), "unlink of a directory");
    let file = open("at/file", O_CREAT | O_WRONLY);
    expect(file, Err(EACCES), "a file");
    let special = on("at/file", Sys::mknodat, 1, [CWD, 0, 0o010644, 0]);
    expect(special, Err(EPERM), "a FIFO");
    let renamed = two(Sys::renameat2, "at/two", "at/new");
    expect(renamed, Err(EPERM), "a rename");
    expect(two(Sys::linkat, "at/two", "at/new"), Err(EPERM), "a link");
    let helper = autofs.helper(|| rmdir("at/one/in"));
    expect(helper.finish("a helper"), Ok(()), "a helper");
    must(rmdir("at/one"), "rmdir");
    must(unlink("at/two"), "unlink");
    expect(names("at"), Vec::<String>::new(), "what is left");
    must(on("at", Sys::fchownat, 1, [CWD, 0, 0, 0, 0]), "chown");

    // A listing goes on where it was.
    for number in 0..200 {
        must(mkdir(&format!("at/{number}")), "mkdir");
    }
    let entries = must(fs::read_dir(path("at")), "a list");
    let mut seen: Vec<String> = Vec::new();
    for entry in entries {
        let name = must(entry, "an entry").file_name();
        let name = name.to_string_lossy().into_owned();
        must(rmdir(&format!("at/{name}")), "rmdir");
        seen.push(name);
    }
    seen.sort();
    seen.dedup();
    expect(seen.len(), 200, "a list of what goes");
}

/// What the kernel tells the daemon and shows.
fn what_it_tells(autofs: &Autofs) {
    let root = must(fs::metadata(path("at")), "the root");
    let user = autofs.visitor(|| {
        become_user(1000, 100, &[]);
        stat("at/a name", 0)
    });
    let request = autofs.expect(MISSING_NAME, "a user");
    let want = Request {
        kind: MISSING_NAME,
        token: request.token,
        dev: autofs.dev,
        ino: root.ino(),
        uid: 1000,
        gid: 100,
        pid: user.0,
        tgid: user.0,
        name: "a name".into(),
    };
    expect(&request, &want, "the request");
    provide(&request);
    autofs.ready(&request);
    expect(user.finish("a user"), Ok(()), "a user");
    let shown = must(fs::read_to_string("/proc/self/mounts"), "mounts");
    if !shown.contains(",maxproto=5,indirect,pipe_ino=") {
        fail(format!("no indirect autofs in {shown}"));
    }

    const INDIRECT: u64 = 1;
    let ask = |fd, kind| {
        let root = path("at");
        let is_mount = control(Control::IsMountPoint, fd, kind, Some(&root));
        is_mount.map(|(result, _, argument)| (result, halves(argument)))
    };
    let magic = MAGIC as u32;
    let mounted = Ok((1, (autofs.dev, magic)));
    expect(ask(-1, INDIRECT), mounted, "ISMOUNTPOINT by type");
    let filled = ask(autofs.root, 0);
    expect(filled, Ok((1, (autofs.dev, 0))), "with a mount in it");
    withdraw("a name");
    let empty = ask(autofs.root, 0);
    expect(empty, Ok((0, (autofs.dev, 0))), "without");
}

fn failures(autofs: &Autofs) {
    let visitor = || autofs.visitor(|| stat("at/name/file", 0));
    let failed = visitor();
    let request = autofs.expect(MISSING_NAME, "a visitor");
    autofs.fail(&request, ENODEV);
    expect(failed.finish("a failure"), Err(ENODEV), "a failure");

    let lied = visitor();
    let request = autofs.expect(MISSING_NAME, "a visitor");
    autofs.ready(&request);
    expect(lied.finish("no name"), Err(ENOENT), "no name after all");
    autofs.expect_none("no name after all");

    // One that is never mounted on ends the walk as a ring of links does.
    let bare = visitor();
    let deadline = Instant::now() + PATIENCE;
    let result = loop {
        if let Some(result) = bare.result() {
            break result;
        }
        if let Some(request) = autofs.request(Duration::from_millis(1)) {
            let _ = mkdir("at/name");
            autofs.ready(&request);
        }
        if Instant::now() > deadline {
            fail("a visitor asks for ever");
        }
    };
    expect(result, Err(ELOOP), "a directory without a mount");
    must(rmdir("at/name"), "rmdir");
    let (asked, got) = serve(autofs, visitor());
    expect((asked.len(), got), (1, Ok(())), "after all that");
    withdraw("name");
}

/// One request does for all who come to a name, and none waits for another
/// name.
fn many_visitors(autofs: &Autofs) {
    let first = [(); 4].map(|()| autofs.visitor(|| stat("at/first/file", 0)));
    let request = autofs.expect(MISSING_NAME, "the first");
    let second = [(); 4].map(|()| autofs.visitor(|| stat("at/second/file", 0)));
    let other = autofs.expect(MISSING_NAME, "the second");
    autofs.expect_none("two names");
    expect(&*request.name, "first", "a name");
    expect(&*other.name, "second", "a name");
    provide(&other);
    autofs.ready(&other);
    for visitor in second {
        expect(visitor.finish("the second"), Ok(()), "the second");
    }
    for visitor in &first {
        visitor.expect_waiting("the first");
    }
    // It may not be ready to be seen.
    provide(&request);
    let late = autofs.visitor(|| stat("at/first/file", 0));
    late.expect_waiting("a late one");
    autofs.ready(&request);
    for visitor in first.iter().chain([&late]) {
        expect(visitor.finish("the first"), Ok(()), "the first");
    }
    withdraw("first");
    withdraw("second");

    // Whoever waits can be killed, and the others wait on.
    let doomed = autofs.visitor(|| stat("at/first/file", 0));
    let request = autofs.expect(MISSING_NAME, "one to be killed");
    let other = autofs.visitor(|| stat("at/first/file", 0));
    other.expect_waiting("the other");
    kill(&doomed);
    provide(&request);
    autofs.ready(&request);
    expect(other.finish("the other"), Ok(()), "the other");
    withdraw("first");
}

fn kill(visitor: &Visitor) {
    let args = [visitor.0 as u64, sys::SIGKILL as u64];
    must(call(Sys::kill, args), "kill");
    let ended = sys::term_signal(sys::wait(visitor.0));
    expect(ended, Some(sys::SIGKILL), "the killed one");
}

/// One user cannot keep the daemon from the others.
fn a_greedy_user(autofs: &Autofs) {
    const MORE: usize = 4;
    let user = |uid: u32, name: String| {
        autofs.visitor(move || {
            become_user(uid, 100, &[]);
            stat(&format!("at/{name}/file"), 0)
        })
    };
    let greedy: Vec<Visitor> = (0..MOST_OF_USER + MORE)
        .map(|number| user(1000, format!("greedy{number}")))
        .collect();
    let held: Vec<Request> = (0..MOST_OF_USER)
        .map(|_| autofs.expect(MISSING_NAME, "a greedy user"))
        .collect();
    autofs.expect_none("a user with as many requests as one has");

    let modest = user(1001, "modest".into());
    let request = autofs.expect(MISSING_NAME, "another user");
    expect((&*request.name, request.uid), ("modest", 1001), "a request");
    provide(&request);
    autofs.ready(&request);
    expect(modest.finish("another user"), Ok(()), "another user");
    withdraw("modest");
    autofs.expect_none("a place of another user");

    // Each place that gets free is for one.
    let mut held = VecDeque::from(held);
    for _ in 0..MORE {
        autofs.fail(&held.pop_front().expect("a request"), ENODEV);
        held.push_back(autofs.expect(MISSING_NAME, "a free place"));
        autofs.expect_none("one free place");
    }
    for request in held {
        autofs.fail(&request, ENODEV);
    }
    for visitor in greedy {
        let got = visitor.finish("a greedy user");
        expect(got, Err(ENODEV), "a greedy user");
    }
}

/// Idle names go one by one, and come back for the next visitor.
fn expiry(autofs: &Autofs) {
    let refused = |how, why: &str| {
        let expiry = autofs.expire(how);
        expect(expiry.finish(why), Err(EAGAIN), why);
        autofs.expect_none(why);
    };
    refused(IMMEDIATE, "an empty root");
    must(mkdir("at/bare"), "mkdir");
    refused(IMMEDIATE, "a directory without a mount");
    for name in ["at/busy", "at/idle"] {
        must(mkdir(name), name);
        fill(&path(name));
    }
    refused(0, "without a timeout");
    let file = must(open("at/busy/file", 0), "a file") as i32;

    // Whoever comes while the mount goes waits for that, and asks.
    let expiry = autofs.expire(IMMEDIATE);
    let request = autofs.expect(EXPIRE_NAME, "an idle mount");
    expect(&*request.name, "idle", "what is idle");
    let visitor = autofs.visitor(|| open("at/idle/file", 0));
    visitor.expect_waiting("a mount that goes");
    let other = autofs.visitor(|| open("at/busy/file", 0));
    expect(other.finish("another name"), Ok(()), "another name");
    withdraw("idle");
    visitor.expect_waiting("a name that is gone");
    autofs.ready(&request);
    expect(expiry.finish("expiry"), Ok(()), "expiry");
    let (asked, got) = serve(autofs, visitor);
    expect((asked.join(" "), got), ("idle".into(), Ok(())), "after it");

    // The daemon may leave the mount.
    let expiry = autofs.expire(IMMEDIATE);
    let request = autofs.expect(EXPIRE_NAME, "an idle mount");
    let visitor = autofs.visitor(|| open("at/idle/file", 0));
    visitor.expect_waiting("a mount that may go");
    autofs.fail(&request, EBUSY);
    expect(expiry.finish("a refusal"), Err(EBUSY), "a refusal");
    let (asked, got) = serve(autofs, visitor);
    expect((asked.len(), got), (0, Ok(())), "after a refusal");
    close(file);
    for name in ["busy", "idle"] {
        withdraw(name);
    }
    must(rmdir("at/bare"), "rmdir");

    let link = |name: &str| must(link_to(&path("other"), &format!("at/{name}")), "symlink");
    link("link");
    let expiry = autofs.expire(IMMEDIATE);
    let request = autofs.expect(EXPIRE_NAME, "a symlink");
    must(unlink("at/link"), "unlink");
    autofs.ready(&request);
    expect(expiry.finish("a symlink"), Ok(()), "a symlink");
}

/// `AUTOFS_DEV_IOCTL_TIMEOUT` of all names and of one.
fn timeouts(autofs: &Autofs) {
    let set = |name: Option<&str>, seconds: u64| {
        let result = control(Control::Timeout, autofs.root, seconds, name);
        result.map(|(_, _, before)| before)
    };
    expect(set(None, 1), Ok(0), "TIMEOUT");
    expect(set(Some("slow"), 9), Err(ENOENT), "of no name");
    for name in ["at/slow", "at/never", "at/quick"] {
        must(mkdir(name), name);
        fill(&path(name));
    }
    expect(set(Some("slow"), 100), Ok(1), "of a name");
    expect(set(Some("slow"), 90), Ok(100), "of a name again");
    expect(set(Some("never"), 0), Ok(1), "never");
    expect(set(Some("/slow"), 9), Err(EINVAL), "of a path");
    let young = autofs.expire(0).finish("young mounts");
    expect(young, Err(EAGAIN), "young mounts");
    let expire = |name: &str| {
        let expiry = autofs.expire(0);
        let request = autofs.expect(EXPIRE_NAME, name);
        expect(&*request.name, name, "what is idle");
        withdraw(name);
        autofs.ready(&request);
        expect(expiry.finish(name), Ok(()), name);
    };
    std::thread::sleep(Duration::from_millis(1100));
    expire("quick");
    let rest = autofs.expire(0).finish("the rest");
    expect(rest, Err(EAGAIN), "the rest");
    expect(set(Some("never"), u64::MAX), Ok(1), "as the others");
    expire("never");
    withdraw("slow");
    expect(set(None, 0), Ok(1), "TIMEOUT again");
}

/// It would never see what the daemon mounts.
fn another_namespace(autofs: &Autofs) {
    let apart = autofs.visitor(|| {
        must(unshare(CLONE_NEWNS), "unshare");
        stat("at/name", 0)
    });
    let (asked, got) = serve(autofs, apart);
    expect((asked.len(), got), (0, Err(EPERM)), "a private copy");
}

/// Without a daemon the names stay as they are.
fn without_a_daemon(autofs: &mut Autofs) {
    must(mkdir("at/there"), "mkdir");
    let waits = autofs.visitor(|| stat("at/name", 0));
    autofs.expect(MISSING_NAME, "a visitor");
    must(autofs.control(Control::Catatonic, 0), "CATATONIC");
    expect(waits.finish("no daemon"), Err(ENOENT), "no daemon");
    let calls: [(Make, Result<(), i32>); 5] = [
        (|| stat("at/name", 0), Err(ENOENT)),
        (|| open("at/there", 0), Ok(())),
        (|| stat("at/there/file", 0), Err(ENOENT)),
        (|| mkdir("at/new"), Err(EACCES)),
        (|| rmdir("at/there"), Err(EACCES)),
    ];
    for (number, (call, result)) in calls.into_iter().enumerate() {
        let what = format!("call {number} without a daemon");
        expect(autofs.visitor(call).finish(&what), result, &what);
        expect(autofs.helper(call).finish(&what), result, &what);
    }

    close(autofs.pipe);
    let (pipe, writer) = sys::pipe_pair();
    let set = pair(writer as u32, 0);
    must(autofs.control(Control::SetPipe, set), "SETPIPEFD");
    close(writer);
    autofs.pipe = pipe;
    let (asked, got) = serve(autofs, autofs.visitor(|| stat("at/there/file", 0)));
    expect((asked.len(), got), (1, Ok(())), "a new daemon");
    withdraw("there");
}

fn main() {
    if !std::path::Path::new("/dev/autofs").exists() {
        skip("the kernel has no autofs");
    }
    inside(0, || {
        // The first process of a machine and its children may be in none.
        must(call(Sys::setpgid, [0, 0]), "setpgid");
        let _ = fs::remove_dir_all(HERE);
        for name in ["at", "other"] {
            must(fs::create_dir_all(path(name)), name);
        }
        must(symlink("at/name", path("link")), "a link");
        let mut autofs = Autofs::indirect(&path("at"));
        who_misses_a_name(&autofs);
        who_wants_a_mount(&autofs);
        no_mount_needed(&autofs);
        who_makes_names(&autofs);
        what_it_tells(&autofs);
        failures(&autofs);
        many_visitors(&autofs);
        if is_epitaph() {
            a_greedy_user(&autofs);
        }
        expiry(&autofs);
        timeouts(&autofs);
        another_namespace(&autofs);
        without_a_daemon(&mut autofs);
    });
}
