//! Mount options as mount(2) takes them: flags and the filesystem's own.

pub const READ_ONLY: u64 = 1;
pub const REMOUNT: u64 = 1 << 5;
pub const BIND: u64 = 1 << 12;
pub const RECURSIVE: u64 = 1 << 14;
const SILENT: u64 = 1 << 15;

/// Each option, the flags it sets, and the flags it clears.
const OPTIONS: [(&str, u64, u64); 31] = [
    ("ro", READ_ONLY, 0),
    ("rw", 0, READ_ONLY),
    ("nosuid", 1 << 1, 0),
    ("suid", 0, 1 << 1),
    ("nodev", 1 << 2, 0),
    ("dev", 0, 1 << 2),
    ("noexec", 1 << 3, 0),
    ("exec", 0, 1 << 3),
    ("sync", 1 << 4, 0),
    ("async", 0, 1 << 4),
    ("remount", REMOUNT, 0),
    ("mand", 1 << 6, 0),
    ("nomand", 0, 1 << 6),
    ("dirsync", 1 << 7, 0),
    ("nosymfollow", 1 << 8, 0),
    ("noatime", 1 << 10, 0),
    ("atime", 0, 1 << 10),
    ("nodiratime", 1 << 11, 0),
    ("diratime", 0, 1 << 11),
    ("bind", BIND, 0),
    ("rbind", BIND | RECURSIVE, 0),
    ("move", 1 << 13, 0),
    ("silent", SILENT, 0),
    ("loud", 0, SILENT),
    ("relatime", 1 << 21, 0),
    ("norelatime", 0, 1 << 21),
    ("strictatime", 1 << 24, 0),
    ("nostrictatime", 0, 1 << 24),
    ("lazytime", 1 << 25, 0),
    ("nolazytime", 0, 1 << 25),
    ("defaults", 0, 0),
];

/// How mounts below reach this one and back, which mount(2) sets in a call
/// of its own.
const PROPAGATION: [(&str, u64); 4] = [
    ("unbindable", 1 << 17),
    ("private", 1 << 18),
    ("slave", 1 << 19),
    ("shared", 1 << 20),
];

/// Options for the programs that read fstab, which the kernel never sees.
const FOR_PROGRAMS: [&str; 12] = [
    "_netdev", "auto", "fail", "group", "noauto", "nofail", "nogroup", "noowner", "nouser",
    "owner", "user", "users",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub flags: u64,
    /// The flags of a second call, or 0.
    pub propagation: u64,
    /// What is left for the filesystem.
    pub data: String,
}

/// One call of mount(2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub flags: u64,
    /// Whether it takes the source, the type and the filesystem's options.
    pub full: bool,
}

impl Options {
    /// The calls that make the mount. The kernel looks at the flags of a bind
    /// mount only when it is changed afterwards.
    pub fn calls(&self) -> Vec<Call> {
        let short = |flags| Call { flags, full: false };
        let own = self.flags & !(BIND | RECURSIVE | REMOUNT | SILENT);
        let mut calls = Vec::new();
        if self.flags & BIND == 0 || self.flags & REMOUNT != 0 {
            calls.push(Call {
                flags: self.flags,
                full: true,
            });
        } else {
            calls.push(Call {
                flags: self.flags & (BIND | RECURSIVE | SILENT),
                full: true,
            });
            if own != 0 {
                calls.push(short(REMOUNT | BIND | own));
            }
        }
        if self.propagation != 0 {
            calls.push(short(self.propagation));
        }
        calls
    }
}

/// Whether only the `mount` program can make a mount: it sets up loop disks,
/// finds the type that a disk has, and starts the program that serves the
/// files of the types `fuse` and `fuse.NAME`. Such a mount has its server
/// already when its options change. For the files of an NFS server it starts
/// `mount.nfs`, which adds the server's address to the options.
pub fn needs_program(kind: &str, text: &str) -> bool {
    let is_served = kind == "fuse" || kind.starts_with("fuse.");
    match options(text) {
        Some(options) => {
            matches!(kind, "" | "auto" | "nfs" | "nfs4")
                || is_served && options.flags & REMOUNT == 0
        }
        None => true,
    }
}

/// The arguments of the `mount` program for a mount.
pub fn arguments(what: &str, place: &str, kind: &str, options: &str) -> Vec<String> {
    let mut arguments = vec!["mount", what, place];
    for (flag, value) in [("-t", kind), ("-o", options)] {
        if !value.is_empty() {
            arguments.extend([flag, value]);
        }
    }
    arguments.into_iter().map(String::from).collect()
}

/// What the `mount` program does itself besides the mount, for an option such
/// as `X-mount.subdir`. The manager makes the mount point either way.
const BY_PROGRAM: [&str; 5] = ["subdir", "owner", "group", "mode", "idmap"];

/// Sorts comma-separated options. `None` if one of them needs the `mount`
/// program, as `loop` does.
pub fn options(text: &str) -> Option<Options> {
    let mut options = Options::default();
    let mut data: Vec<&str> = Vec::new();
    for option in split(text) {
        let key = option.split('=').next().unwrap_or(option);
        if let Some((_, set, clear)) = OPTIONS.iter().find(|(name, ..)| *name == option) {
            options.flags = options.flags & !clear | set;
        } else if let Some(propagation) = propagation(option) {
            options.propagation = propagation;
        } else if key == "loop" || key == "offset" || key == "sizelimit" || is_by_program(key) {
            return None;
        } else if !(option.is_empty()
            || FOR_PROGRAMS.contains(&key)
            || key == "comment"
            || key.starts_with("x-")
            || key.starts_with("X-"))
        {
            data.push(option);
        }
    }
    options.data = data.join(",");
    Some(options)
}

fn is_by_program(key: &str) -> bool {
    let names = ["X-mount.", "x-mount."];
    let name = names.iter().find_map(|prefix| key.strip_prefix(prefix));
    name.is_some_and(|name| BY_PROGRAM.contains(&name))
}

fn propagation(option: &str) -> Option<u64> {
    let find = |name: &str| PROPAGATION.iter().find(|(known, _)| *known == name);
    match find(option) {
        Some((_, flag)) => Some(*flag),
        None => find(option.strip_prefix('r')?).map(|(_, flag)| flag | RECURSIVE),
    }
}

/// Splits at the commas outside double quotes, which a security label may
/// hold.
fn split(text: &str) -> Vec<&str> {
    let mut quoted = false;
    text.split(|c| {
        quoted ^= c == '"';
        c == ',' && !quoted
    })
    .collect()
}
