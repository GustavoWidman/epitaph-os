//! Mounts that wait for a visitor, with the first process for their daemon.
//! Under each kernel somebody waits for something that the daemon has read of,
//! for something that waits in its pipe, for a mount that is about to go and for
//! that to be gone. The next kernel has them all go on.

use std::fs::{self, File, Permissions};
use std::io::Read;
use std::os::unix::fs::{chown, symlink, MetadataExt, PermissionsExt};
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::autofs::{control, fill, halves, Autofs, Control, Request, Visitor};
use cases::autofs::{EXPIRE_NAME, IMMEDIATE, MISSING, MISSING_NAME};
use cases::identity::{expect, must};
use cases::raw::{call, Sys, EACCES, EAGAIN, EINVAL, ENOENT};

use crate::stay::{entries, make, unmount};

const DIRECT: &str = "/wait/direct";
const NAMES: &str = "/wait/names";
/// One whose daemon is gone.
const SILENT: &str = "/wait/silent";
/// One whose daemon answers at once.
const PROMPT: &str = "/wait/prompt";
/// The files that the daemon made and that stay.
const MADE: [&str; 5] = [
    NAMES,
    "/wait/names/tree",
    "/wait/names/tree/link",
    DIRECT,
    SILENT,
];
/// After how many seconds a mount is idle under the first kernel.
const TIMEOUT: u64 = 300;
/// The same of one that somebody last used under another kernel.
const SHORT: Duration = Duration::from_secs(3);
/// For whom something was mounted at [`DIRECT`].
const VISITOR: (u32, u32) = (7, 8);

pub struct Automounts {
    direct: Autofs,
    names: Autofs,
    silent: Autofs,
    prompt: Autofs,
    /// Keep the mounts below from being idle.
    _used: [File; 2],
    /// `/dev/autofs`, which stays open.
    control: File,
    /// Somebody has read a part of the names in here.
    listed: File,
    /// The highest of a request that waits.
    last_token: u32,
    /// That of a request which was answered after all of those came.
    answered: u32,
    seen: Vec<String>,
}

/// Those who wait while the next kernel starts.
pub struct Waiting {
    number: u32,
    asked: (Visitor, Request),
    denied: (Visitor, Request),
    /// The daemon has not read of this one.
    unread: Visitor,
    /// Has a mount go away.
    expirer: (Visitor, Request),
    /// Wants what is about to go.
    late: Visitor,
    /// When something was mounted that is idle [`SHORT`] later.
    since: Instant,
}

fn path(name: &str, number: u32) -> String {
    format!("{NAMES}/{name}-{number}")
}

/// Looks at the file that each mount has.
fn look(path: &str) -> Result<u64, i32> {
    let found = fs::metadata(format!("{path}/file"));
    let found = found.map(|_| 0);
    found.map_err(|why| why.raw_os_error().unwrap_or(EINVAL))
}

/// Has the daemon mount something at `path`.
fn mount_at(path: &str) {
    make(path);
    fill(path);
}

fn remove(path: &str) {
    must(unmount(path, 0), path);
    must(fs::remove_dir(path), path);
}

fn seen() -> Vec<String> {
    let of = |path: &str| {
        let file = must(fs::symlink_metadata(path), path);
        format!(
            "{path}: device {:x} ino {} mode {:o} links {} owner {}:{} read {}.{} changed {}.{} {}.{}",
            file.dev(),
            file.ino(),
            file.mode(),
            file.nlink(),
            file.uid(),
            file.gid(),
            file.atime(),
            file.atime_nsec(),
            file.mtime(),
            file.mtime_nsec(),
            file.ctime(),
            file.ctime_nsec(),
        )
    };
    MADE.map(of).to_vec()
}

impl Automounts {
    /// The caller is the daemon, and can be asked for mounts from here on.
    pub fn mount() -> Self {
        [DIRECT, NAMES, SILENT, PROMPT].into_iter().for_each(make);
        let direct = Autofs::new(DIRECT);
        let names = Autofs::indirect(NAMES);
        let silent = Autofs::indirect(SILENT);
        let prompt = Autofs::new(PROMPT);
        must(silent.control(Control::Catatonic, 0), "CATATONIC");
        // Which changes one of its times and not the others.
        must(
            fs::set_permissions(SILENT, Permissions::from_mode(0o750)),
            SILENT,
        );
        must(chown(NAMES, Some(5), Some(6)), NAMES);
        must(
            fs::set_permissions(NAMES, Permissions::from_mode(0o711)),
            NAMES,
        );
        // Its place stays free.
        let gone = path("gone", 0);
        make(&gone);
        must(fs::remove_dir(&gone), &gone);
        let used = ["held", "tree/leaf"].map(|name| {
            let path = format!("{NAMES}/{name}");
            mount_at(&path);
            let file = format!("{path}/file");
            must(File::open(&file), &file)
        });
        must(symlink("leaf", MADE[2]), MADE[2]);
        must(names.control(Control::Timeout, TIMEOUT), "TIMEOUT");
        set_timeout(&names, "tree", 1);
        let (_, visited) = direct.visit(|| {
            must(call(Sys::setgid, [VISITOR.1.into()]), "setgid");
            must(call(Sys::setuid, [VISITOR.0.into()]), "setuid");
            look(DIRECT)
        });
        expect(visited, Ok(()), "a user");
        Self {
            direct,
            names,
            silent,
            prompt,
            _used: used,
            control: must(File::open("/dev/autofs"), "/dev/autofs"),
            listed: must(File::open(NAMES), NAMES),
            last_token: 0,
            answered: 0,
            seen: Vec::new(),
        }
    }

    /// Somebody comes, before the `number`th kernel starts.
    pub fn visit(&mut self, number: u32) -> Waiting {
        let names = &self.names;
        let wanted = path("asked", number);
        let asked = names.visitor(|| look(&wanted));
        let asked = (asked, names.expect(MISSING_NAME, "who asks"));
        let denied = self.direct.visitor(|| look(DIRECT));
        let denied = (denied, self.direct.expect(MISSING, "who is denied"));
        let idle = path("idle", number);
        mount_at(&idle);
        let expirer = names.expire(IMMEDIATE);
        let expirer = (expirer, names.expect(EXPIRE_NAME, "a mount that is idle"));
        expect(&expirer.1.name, &format!("idle-{number}"), "what is idle");
        let late = names.visitor(|| look(&idle));
        let wanted = path("unread", number);
        let unread = names.visitor(|| look(&wanted));
        for (who, visitor) in [
            ("who asks", &asked.0),
            ("who is denied", &denied.0),
            ("who has a mount go", &expirer.0),
            ("who is late", &late),
            ("who is not read of", &unread),
        ] {
            visitor.expect_waiting(who);
        }
        let visitor = self.prompt.visitor(|| look(PROMPT));
        let request = self.prompt.expect(MISSING, "who gets an answer");
        self.prompt.fail(&request, ENOENT);
        expect(visitor.finish("prompt"), Err(ENOENT), "a visit for nothing");
        self.answered = request.token;
        let since = Instant::now();
        mount_at(&path("aged", number));
        set_timeout(names, &format!("aged-{number}"), SHORT.as_secs());
        self.listed = must(File::open(NAMES), NAMES);
        expect(
            entries(&self.listed, 64),
            [".", ".."].map(String::from).to_vec(),
            "names",
        );
        self.seen = seen();
        for (_, request) in [&asked, &denied, &expirer] {
            self.last_token = self.last_token.max(request.token);
        }
        Waiting {
            number,
            asked,
            denied,
            unread,
            expirer,
            late,
            since,
        }
    }

    /// Does under the `number`th kernel what those who `wait` came for.
    pub fn answer(&mut self, wait: Waiting) {
        let Waiting {
            number,
            asked,
            denied,
            unread,
            expirer,
            late,
            since,
        } = wait;
        let names = &self.names;
        expect(seen(), self.seen.clone(), "the files of an autofs");
        let listed = entries(&self.listed, 4096);
        let wanted = ["held", "tree"].map(String::from).into_iter();
        let wanted = wanted.chain(["idle", "aged"].map(|name| format!("{name}-{number}")));
        expect(listed, wanted.collect(), "the rest of the names");
        let link = must(fs::read_link(MADE[2]), MADE[2]);
        expect(link.to_str(), Some("leaf"), "a symbolic link");
        // It gets a place that none has.
        let new = format!("{}/new", MADE[1]);
        make(&new);
        let tree = entries(&must(File::open(MADE[1]), MADE[1]), 4096);
        let wanted = [".", "..", "leaf", "link", "new"].map(String::from);
        expect(tree, wanted.to_vec(), "names below a name");
        must(fs::remove_dir(&new), &new);
        let read = (&self.control).read(&mut [0; 8]);
        let why = read.err().and_then(|why| why.raw_os_error());
        expect(why, Some(EINVAL), "reading /dev/autofs");
        let timeout = TIMEOUT + u64::from(number);
        let before = names.control(Control::Timeout, timeout);
        expect(before, Ok(timeout - 1), "the timeout of the last kernel");
        let before = set_timeout(names, "tree", u64::from(number) + 1);
        expect(before, u64::from(number), "the timeout of a name");
        let owner = control(Control::Requester, self.direct.root, 0, Some(DIRECT));
        let (_, _, owner) = must(owner, "REQUESTER");
        expect(halves(owner), VISITOR, "for whom something was mounted");

        // Those who waited come again, and the daemon does not hear of them.
        let request = names.expect(MISSING_NAME, "who is not read of");
        expect(&request.name, &format!("unread-{number}"), "who is there");
        expect(request.tgid, unread.0, "who asks");
        expect(request.dev, names.dev, "the device of an autofs");
        expect(request.token > self.last_token, true, "a new token");
        names.expect_none("those that the daemon has read of");
        self.direct.expect_none("the same of another autofs");
        for (name, visitor, request) in
            [("asked", &asked.0, &asked.1), ("unread", &unread, &request)]
        {
            visitor.expect_waiting(name);
            let path = path(name, number);
            mount_at(&path);
            names.ready(request);
            expect(visitor.finish(name), Ok(()), "a mount that came");
        }
        self.direct.fail(&denied.1, EACCES);
        expect(
            denied.0.finish("denied"),
            Err(EACCES),
            "a mount that did not come",
        );

        expirer.0.expect_waiting("who has a mount go");
        late.expect_waiting("who is late");
        remove(&path("idle", number));
        names.ready(&expirer.1);
        expect(expirer.0.finish("expired"), Ok(()), "a mount that went");
        // The daemon is asked for it again.
        let request = names.expect(MISSING_NAME, "who is late");
        expect(&request.name, &expirer.1.name, "what was idle");
        expect(request.tgid, late.0, "who is late");
        let is_new = request.token > self.answered;
        expect(is_new, true, "a token that nobody had");
        mount_at(&path("idle", number));
        names.ready(&request);
        expect(late.finish("late"), Ok(()), "a mount that came back");
        self.last_token = request.token;
        for name in ["asked", "unread", "idle"] {
            remove(&path(name, number));
        }
        self.expire_aged(number, since);
        let names = &self.names;
        let expirer = names.expire(IMMEDIATE);
        expect(expirer.finish("again"), Err(EAGAIN), "nothing is idle");

        let nobody = self.silent.visitor(|| look(&format!("{SILENT}/none")));
        expect(nobody.finish("silent"), Err(ENOENT), "one without a daemon");
    }

    /// Has go what is idle by the time that it had under the last kernel. The
    /// first one shows it, as this may take a while.
    fn expire_aged(&self, number: u32, since: Instant) {
        let aged = path("aged", number);
        if number > 1 {
            return remove(&aged);
        }
        sleep((since + SHORT).saturating_duration_since(Instant::now()));
        let expirer = self.names.expire(0);
        let request = self.names.expect(EXPIRE_NAME, "a mount that nobody used");
        expect(&request.name, &format!("aged-{number}"), "what is idle");
        remove(&aged);
        self.names.ready(&request);
        expect(expirer.finish("aged"), Ok(()), "it went");
    }
}

/// Has what is at `name` idle after `seconds`, and returns what it was.
fn set_timeout(autofs: &Autofs, name: &str, seconds: u64) -> u64 {
    let set = control(Control::Timeout, autofs.root, seconds, Some(name));
    must(set, name).2
}
