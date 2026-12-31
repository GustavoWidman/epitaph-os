//! Linux's NFS server on a machine of the test's own. What programs of
//! nfs-utils tell it elsewhere, it hears from here: the one directory that it
//! serves, and which clients it knew before it restarted.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::namespaces::{
    mount, must, umount, unshare, CLONE_NEWNET, CLONE_NEWNS, MNT_DETACH, MS_PRIVATE, MS_REC,
};
use crate::networks::Machine;
use crate::{fail, skip, sys};

const HERE: &str = "/tmp/nfsd";
/// Where the files are that it serves.
pub const FILES: &str = "/tmp/nfsd/files";
/// Seconds, the least that it takes.
pub const LEASE: u64 = 10;
/// Later than any test.
pub const NEVER: u32 = i32::MAX as u32;
/// Of an export: ports above 1023 are fine, a file is not looked for in the
/// directory that is exported, and the export has a number for a name.
const FLAGS: u32 = 0x2 | 0x400 | 0x2000;
const READ_ONLY: u32 = 0x1;
const ENODEV: i32 = 19;
/// What is mounted here.
const DIRS: [(&str, &str); 3] = [
    ("control", "nfsd"),
    ("pipes", "rpc_pipefs"),
    ("files", "tmpfs"),
];

/// A file that a client has open at the server.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Opened {
    pub file: String,
    /// The number that `nfs::client::owner_name` made a name of. Another client
    /// may have named it otherwise.
    pub owner: Option<u64>,
    /// 1 to read, 2 to write, 3 for both.
    pub access: u32,
    /// The server took it away, and keeps its name until the client frees it.
    pub is_revoked: bool,
}

/// The clients that may have back what they had open before a restart.
#[derive(Default)]
struct Known {
    /// Those of this run, and those of the ones before.
    now: Vec<Vec<u8>>,
    before: Vec<Vec<u8>>,
}

pub struct Nfsd {
    known: Arc<Mutex<Known>>,
    /// The addresses of the machines that it serves.
    clients: Vec<&'static str>,
    /// What it exports. The place of each is its number.
    exports: Vec<String>,
    /// How it exports that.
    flags: u32,
}

impl Nfsd {
    /// Ends the test as skipped on a kernel that is no NFS server.
    pub fn new() -> Nfsd {
        must(unshare(CLONE_NEWNET), "unshare");
        Machine::of(unsafe { sys::getpid() }).raise("lo");
        Nfsd::serving("127.0.0.1")
    }

    /// [`new`](Self::new) for a test that changes nothing over NFS, which a
    /// server is enough for that only reads.
    pub fn reading() -> Nfsd {
        must(unshare(CLONE_NEWNET), "unshare");
        Machine::of(unsafe { sys::getpid() }).raise("lo");
        Nfsd::begin("127.0.0.1", false)
    }

    /// Serves the machine with the address `client`, from the network that the
    /// caller is in.
    pub fn serving(client: &'static str) -> Nfsd {
        Nfsd::begin(client, true)
    }

    fn begin(client: &'static str, writes: bool) -> Nfsd {
        must(unshare(CLONE_NEWNS), "unshare");
        must(mount("", "/", "", MS_REC | MS_PRIVATE), "private mounts");
        for (dir, kind) in DIRS {
            let dir = format!("{HERE}/{dir}");
            must(fs::create_dir_all(&dir), &dir);
            match mount(kind, &dir, kind, 0) {
                Err(ENODEV) => skip(format!("the kernel has no {kind}")),
                result => must(result, kind),
            };
        }
        // What a server has whose clients can keep a file from others.
        if writes && fs::metadata(format!("{HERE}/control/unlock_filesystem")).is_err() {
            skip("the NFS server only reads");
        }
        for name in ["nfsv4leasetime", "nfsv4gracetime"] {
            control(name, &LEASE.to_string());
        }
        // The one version that needs more than one port.
        control("versions", "-3");
        let known = Arc::new(Mutex::new(Known::default()));
        let kept = known.clone();
        thread::spawn(move || keep_records(&kept));
        // It dates clients in whole seconds since the boot, and takes one of
        // second 0 for one that has expired.
        while uptime() < 1.0 {
            thread::sleep(Duration::from_millis(10));
        }
        let server = Nfsd {
            known,
            clients: vec![client],
            exports: vec![FILES.into()],
            flags: if writes { FLAGS } else { FLAGS | READ_ONLY },
        };
        server.start();
        server
    }

    pub fn start(&self) {
        // It forgets these with each stop.
        self.say_exports();
        control("portlist", "tcp 2049");
        control("threads", "8");
    }

    /// Tells the server whom it serves and what, as `rpc.mountd` does when that
    /// is asked.
    pub fn say_exports(&self) {
        self.clients.iter().for_each(|client| allow(client));
        for (number, path) in self.exports.iter().enumerate() {
            export(number, path, self.flags);
        }
    }

    /// Serves the machine with the address `client` as well.
    pub fn serve_also(&mut self, client: &'static str) {
        allow(client);
        self.clients.push(client);
    }

    /// Serves another filesystem as well, at the directory `name` of the first.
    pub fn export_below(&mut self, name: &str) {
        let path = format!("{FILES}/{name}");
        must(fs::create_dir(&path), &path);
        must(mount("tmpfs", &path, "tmpfs", 0), &path);
        export(self.exports.len(), &path, self.flags);
        self.exports.push(path);
    }

    /// What it had for its clients is gone.
    pub fn stop(&self) {
        control("threads", "0");
    }

    pub fn end(self) {
        self.stop();
        for dir in DIRS.map(|(dir, _)| format!("{HERE}/{dir}")) {
            must(umount(&dir, MNT_DETACH), &dir);
        }
        must(fs::remove_dir_all(HERE), HERE);
    }

    /// Lets nobody have back what they had before the restart.
    pub fn forget(&self) {
        *self.known.lock().unwrap() = Known::default();
    }

    /// Has it wait after the next restart for a client that never comes.
    pub fn await_another(&self) {
        self.known.lock().unwrap().now.push(b"nobody".to_vec());
    }

    /// Takes back all that is open, as an administrator does before the
    /// filesystem goes.
    pub fn revoke(&self) {
        control("unlock_filesystem", FILES);
    }

    /// Forgets its clients, as when their lease is over.
    pub fn expire(&self) {
        for client in clients() {
            // It may be gone by itself.
            let _ = write(&format!("{client}/ctl"), "expire");
        }
    }

    /// How many clients it has.
    pub fn clients(&self) -> usize {
        clients().len()
    }

    /// All that clients have open, without what is locked of it.
    pub fn opened(&self) -> Vec<Opened> {
        let states = clients()
            .into_iter()
            .filter_map(|client| fs::read(format!("{client}/states")).ok());
        let mut opened: Vec<Opened> = states
            .flat_map(|states| {
                let states = String::from_utf8_lossy(&states).into_owned();
                let lines = states.lines();
                let opens = lines.filter(|line| !line.contains("type: lock,"));
                opens.map(read_state).collect::<Vec<_>>()
            })
            .collect();
        opened.sort();
        opened
    }
}

/// Tells the server something that it would ask a program for.
pub fn tell(what: &str, line: &str) {
    let path = format!("/proc/self/net/rpc/{what}/channel");
    must(write(&path, line), &path);
}

fn allow(client: &str) {
    tell("auth.unix.ip", &format!("nfsd {client} {NEVER} test"));
}

fn export(number: usize, path: &str, flags: u32) {
    tell(
        "nfsd.export",
        &format!("test {path} {NEVER} {flags} 65534 65534 {number}"),
    );
    // Its number as the four bytes that begin the handles of its files.
    tell(
        "nfsd.fh",
        &format!("test 1 \\x{number:02x}000000 {NEVER} {path}"),
    );
}

/// Seconds since the boot.
fn uptime() -> f64 {
    let text = must(fs::read_to_string("/proc/uptime"), "/proc/uptime");
    let first = text.split(' ').next().and_then(|first| first.parse().ok());
    first.unwrap_or_else(|| fail(format!("no time in /proc/uptime: {text}")))
}

impl Default for Nfsd {
    fn default() -> Nfsd {
        Nfsd::new()
    }
}

/// One line of `states`, such as
/// `- 0x0...: { type: open, access: rw, deny: --, superblock: "00:2a:5", filename: "files/a", owner: "\x00\x01" }`.
fn read_state(line: &str) -> Opened {
    let after = |key: &str| line.split_once(key).map(|(_, rest)| rest);
    if after("type: open").is_none() {
        fail(format!("something other than an open file: {line}"));
    }
    let modes = after("access: ").unwrap_or_default();
    // One that was taken away has no name.
    let file = after("filename: \"").and_then(|rest| rest.split('"').next());
    let owner = after("owner: \"").and_then(|rest| rest.split('"').next());
    let owner = owner.and_then(|owner| owner.rsplit("\\x").next());
    Opened {
        file: file
            .and_then(|path| path.rsplit('/').next())
            .unwrap_or_default()
            .to_string(),
        owner: owner.and_then(|digits| u64::from_str_radix(digits, 16).ok()),
        access: u32::from(modes.starts_with('r')) | u32::from(modes[1..].starts_with('w')) << 1,
        is_revoked: line.contains("admin-revoked"),
    }
}

/// The directories of the clients.
fn clients() -> Vec<String> {
    let dir = format!("{HERE}/control/clients");
    let entries = must(fs::read_dir(&dir), &dir).flatten();
    entries
        .map(|entry| entry.path().display().to_string())
        .collect()
}

fn control(name: &str, line: &str) {
    must(try_control(name, line), &format!("'{line}' to {name}"));
}

/// Writes a line to a file by which the server is run.
pub fn try_control(name: &str, line: &str) -> io::Result<()> {
    write(&format!("{HERE}/control/{name}"), line)
}

/// What such a file says.
pub fn said(name: &str) -> String {
    let path = format!("{HERE}/control/{name}");
    must(fs::read_to_string(&path), &path)
}

/// Writes a line in one go, as these files want it.
fn write(path: &str, line: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.write_all(format!("{line}\n").as_bytes())
}

/// Longest name of a client.
const MOST_NAME: usize = 1024;
/// A question of the server, and the answer: a version, a command, two bytes of
/// status, four that tell questions apart, and a name with its length.
const MESSAGE: usize = 8 + 2 + MOST_NAME;
const EACCES: i16 = 13;
const EINPROGRESS: i16 = 115;

/// Does the work of `nfsdcld`: keeps the names of the clients.
fn keep_records(known: &Mutex<Known>) {
    let path = format!("{HERE}/pipes/nfsd/cld");
    loop {
        // The server makes the pipe when it starts, waits a second for somebody
        // to open it, and takes it away when it stops.
        let Ok(mut pipe) = OpenOptions::new().read(true).write(true).open(&path) else {
            thread::sleep(Duration::from_millis(5));
            continue;
        };
        let inode = pipe.metadata().map(|meta| meta.ino()).ok();
        while inode == fs::metadata(&path).map(|meta| meta.ino()).ok() {
            let mut message = [0; MESSAGE];
            match pipe.read(&mut message) {
                Ok(MESSAGE) => {}
                // A read does not wait.
                _ => {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
            }
            for answer in answers(&mut known.lock().unwrap(), message) {
                // Nobody waits for it if the server stops.
                let _ = pipe.write(&answer);
            }
        }
    }
}

fn answers(known: &mut Known, question: [u8; MESSAGE]) -> Vec<[u8; MESSAGE]> {
    const VERSION: usize = 8;
    let len = u16::from_ne_bytes([question[8], question[9]]);
    let name = question[10..][..usize::from(len).min(MOST_NAME)].to_vec();
    let mut last = question;
    let mut answers = Vec::new();
    let status = match question[1] {
        // A client that may have its opens back after the next restart.
        0 => {
            if !known.now.contains(&name) {
                known.now.push(name);
            }
            0
        }
        // One that left.
        1 => {
            known.now.retain(|other| *other != name);
            0
        }
        2 if known.now.contains(&name) || known.before.contains(&name) => 0,
        2 => -EACCES,
        // Nobody can have anything back from here on.
        3 => {
            known.before.clear();
            0
        }
        // The start: each client of before is told on its own.
        4 => {
            let Known { now, before } = known;
            before.append(now);
            for name in before.iter() {
                let mut answer = question;
                answer[2..4].copy_from_slice(&(-EINPROGRESS).to_ne_bytes());
                answer[8..10].copy_from_slice(&(name.len() as u16).to_ne_bytes());
                answer[10..][..name.len()].copy_from_slice(name);
                answers.push(answer);
            }
            0
        }
        5 => {
            last[VERSION] = 1;
            0
        }
        other => fail(format!("the server asks {other} for its clients")),
    };
    last[2..4].copy_from_slice(&status.to_ne_bytes());
    answers.push(last);
    answers
}
