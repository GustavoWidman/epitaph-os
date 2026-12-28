//! Generators: where their programs are, and the units made from `/etc/fstab`
//! and the kernel's console, as `systemd-fstab-generator` and
//! `systemd-getty-generator` make them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::defaults::{is_bind, is_network};
use crate::name::{ancestors, escape, normalize_path, Kind, Name};

/// A file or link to make in `/run/systemd/generator`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Generated {
    File { path: String, text: String },
    Link { path: String, target: String },
}

impl Generated {
    fn path(&self) -> &str {
        match self {
            Generated::File { path, .. } | Generated::Link { path, .. } => path,
        }
    }
}

/// Where the generators of the system are, the first winning.
pub const DIRECTORIES: [&str; 4] = [
    "/run/systemd/system-generators",
    "/etc/systemd/system-generators",
    "/usr/local/lib/systemd/system-generators",
    "/usr/lib/systemd/system-generators",
];
/// The names of the generators that the manager has in itself. A mask or a
/// program of one of them in [`DIRECTORIES`] stands in its place.
pub const FSTAB_GENERATOR: &str = "systemd-fstab-generator";
pub const GETTY_GENERATOR: &str = "systemd-getty-generator";
pub const DEBUG_GENERATOR: &str = "systemd-debug-generator";
pub const RUN_GENERATOR: &str = "systemd-run-generator";

/// What a name in one of [`DIRECTORIES`] stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// A link to `/dev/null` or an empty file: no generator of that name runs.
    Mask,
    Program,
    /// Nothing to run, which hides no later one.
    Neither,
}

/// The programs that directories like [`DIRECTORIES`] name, each with its
/// path, or with nothing if it is masked. `list` has the names in a
/// directory, and `look` says what is at a path.
pub fn programs(
    directories: &[&str],
    list: &dyn Fn(&str) -> Vec<String>,
    look: &dyn Fn(&str) -> Found,
) -> BTreeMap<String, Option<String>> {
    let mut programs = BTreeMap::new();
    for directory in directories {
        for name in list(directory) {
            if is_hidden_or_backup(&name) || programs.contains_key(&name) {
                continue;
            }
            let path = format!("{directory}/{name}");
            match look(&path) {
                Found::Mask => programs.insert(name, None),
                Found::Program => programs.insert(name, Some(path)),
                Found::Neither => continue,
            };
        }
    }
    programs
}

/// A file that systemd passes over in a directory of programs, and when it
/// looks for `DirectoryNotEmpty=`.
pub fn is_hidden_or_backup(name: &str) -> bool {
    const SUFFIXES: [&str; 18] = [
        "ignore",
        "rpmnew",
        "rpmsave",
        "rpmorig",
        "dpkg-old",
        "dpkg-new",
        "dpkg-tmp",
        "dpkg-dist",
        "dpkg-bak",
        "dpkg-backup",
        "dpkg-remove",
        "ucf-new",
        "ucf-old",
        "ucf-dist",
        "swp",
        "bak",
        "old",
        "new",
    ];
    name.starts_with('.')
        || name.ends_with('~')
        || matches!(name, "lost+found" | "aquota.user" | "aquota.group")
        || name
            .rsplit_once('.')
            .is_some_and(|(_, suffix)| SUFFIXES.contains(&suffix))
}

/// Filesystems nobody writes to, which need no check.
const READ_ONLY: [&str; 5] = ["DM_verity_hash", "cramfs", "erofs", "iso9660", "squashfs"];

/// systemd's program that makes a filesystem or swap area on a device that has
/// nothing on it, and leaves any other device alone.
const MAKEFS: &str = "/run/current-system/systemd/lib/systemd/systemd-makefs";

/// The units that grow a mounted filesystem to the size of its device.
const GROWS: &str = "systemd-growfs@.service";
const GROWS_ROOT: &str = "systemd-growfs-root.service";

/// The mount and swap units of an fstab, and what is wrong with its lines.
/// `has_program` finds a program such as `fsck.ext4`: a filesystem whose
/// line has a pass number is mounted after its check if there is one.
/// `link` says where a path leads that is a symbolic link: the kernel lists a
/// mount where the links on the way to it end, and its unit has that name.
pub fn fstab(
    text: &str,
    has_program: &dyn Fn(&str) -> bool,
    link: &dyn Fn(&str) -> Option<String>,
) -> (Vec<Generated>, Vec<String>) {
    let mut generated = Vec::new();
    let mut problems = Vec::new();
    let places: BTreeSet<String> = text
        .lines()
        .filter_map(|line| normalize_path(&unescape(line.split_whitespace().nth(1)?)))
        .collect();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<String> = line.split_whitespace().map(unescape).collect();
        let [what, place, kind, rest @ ..] = fields.as_slice() else {
            problems.push(format!("too few fields: {line}"));
            continue;
        };
        // Not to be mounted: these are of the program `automount`.
        if kind == "autofs" {
            continue;
        }
        let what = source(what);
        let (path, unit_kind) = if kind == "swap" {
            (&what, Kind::Swap)
        } else {
            (place, Kind::Mount)
        };
        let path_of = |path: &str| {
            let path = normalize_path(path)?;
            Some(match unit_kind {
                Kind::Mount => follow(&path, &places, link),
                _ => path,
            })
        };
        let Some((name, path)) =
            path_of(path).and_then(|path| Some((Name::from_path(&path, unit_kind)?, path)))
        else {
            problems.push(format!("not a {} path: {path}", unit_kind.suffix()));
            continue;
        };
        let options = rest.first().map_or("defaults", String::as_str);
        let pass = rest.get(2).map_or(Ok(0), |pass| pass.parse::<i32>());
        let Ok(pass) = pass else {
            problems.push(format!("not a pass number: {line}"));
            continue;
        };
        let check = (pass > 0)
            .then(|| check(&what, &path, kind, options, has_program))
            .flatten();
        let automounts =
            |option| matches!(option, "x-systemd.automount" | "comment=systemd.automount");
        // The system does not run without these.
        let waits = unit_kind == Kind::Mount && !matches!(path.as_str(), "/" | "/usr");
        let automount = waits && options.split(',').any(automounts);
        // `mount.nfs` would go on trying in a process that nobody waits for.
        let last = options.split(',').rfind(|it| matches!(*it, "bg" | "fg"));
        let tries = matches!(kind.as_str(), "nfs" | "nfs4") && last == Some("bg") && !automount;
        let patient = format!("x-systemd.mount-timeout=infinity,retry=10000,nofail,{options},fg");
        let options = if tries { &patient } else { options };
        let entry = Entry {
            name: &name,
            what: &what,
            place: &path,
            kind,
            options,
            automount,
            check: check.as_deref(),
        };
        generated.extend(units_of(&entry, &mut problems));
    }
    (generated, problems)
}

/// Where a normalized path leads. What is below another mount of the fstab
/// is not looked at, as it may not be there yet or on a server that is gone.
fn follow(path: &str, places: &BTreeSet<String>, link: &dyn Fn(&str) -> Option<String>) -> String {
    /// As many as the kernel follows.
    const MOST: usize = 40;
    let split = |path: &str| -> Vec<String> {
        let names = path.rsplit('/').filter(|name| !matches!(*name, "" | "."));
        names.map(String::from).collect()
    };
    let is_below = |path: &str| {
        let mut above = ancestors(path).skip(1);
        above.any(|path| places.contains(path))
    };
    let mut done = String::new();
    let mut rest = split(path);
    let mut links = 0;
    while let Some(name) = rest.pop() {
        if name == ".." {
            done.truncate(done.rfind('/').unwrap_or(0));
            continue;
        }
        let next = format!("{done}/{name}");
        let target = match is_below(&done) {
            true => None,
            false => link(&next),
        };
        let Some(target) = target else {
            done = next;
            continue;
        };
        links += 1;
        if links > MOST {
            return path.to_string();
        }
        if target.starts_with('/') {
            done.clear();
        }
        rest.extend(split(&target));
    }
    match done.is_empty() {
        true => "/".to_string(),
        false => done,
    }
}

/// The dependencies on the check of the filesystem on `what`, under the
/// conditions of systemd's `generator_write_fsck_deps`. The root has one of
/// its own, as it is mounted before.
fn check(
    what: &str,
    place: &str,
    kind: &str,
    options: &str,
    has_program: &dyn Fn(&str) -> bool,
) -> Option<String> {
    let on_device = what.starts_with("/dev/") || what.starts_with("/sys/");
    let program = match kind {
        "auto" => "fsck".to_string(),
        kind => format!("fsck.{kind}"),
    };
    if place == "/"
        || kind == "swap"
        || is_bind(kind, options)
        || !on_device
        || is_network(kind, "")
        || READ_ONLY.contains(&kind)
        || !has_program(&program)
    {
        return None;
    }
    // The stop of a check that is over must not take `/usr` with it.
    let dependency = if place == "/usr" { "Wants" } else { "Requires" };
    let device = Name::from_path(what, Kind::Device)?;
    let unit = format!("systemd-fsck@{}.service", device.stem());
    Some(format!("{dependency}={unit}\nAfter={unit}\n"))
}

struct Entry<'a> {
    name: &'a Name,
    what: &'a str,
    place: &'a str,
    kind: &'a str,
    options: &'a str,
    /// To be mounted at its first use, `noauto` or not.
    automount: bool,
    check: Option<&'a str>,
}

impl Entry<'_> {
    /// The unit that makes the filesystem or swap area before its use, or why
    /// there can be none.
    fn maker(&self) -> Result<Generated, &'static str> {
        let device = Name::from_path(self.what, Kind::Device)
            .filter(|_| self.what.starts_with("/dev/"))
            .ok_or("it is on no device")?;
        let device = device.stem();
        let (path, before) = match self.name.kind() {
            Kind::Swap => (format!("systemd-mkswap@{device}.service"), String::new()),
            _ if self.kind == "auto" => return Err("its type is not given"),
            _ => (
                format!("systemd-makefs@{device}.service"),
                format!(" systemd-fsck@{device}.service"),
            ),
        };
        let text = format!(
            "[Unit]\n\
             Description=Make {} on %f\n\
             SourcePath=/etc/fstab\n\
             DefaultDependencies=no\n\
             BindsTo=%i.device\n\
             After=%i.device\n\
             Before={}{before} shutdown.target\n\
             Conflicts=shutdown.target\n\
             \n\
             [Service]\n\
             Type=oneshot\n\
             RemainAfterExit=yes\n\
             ExecStart={MAKEFS} {} %f\n\
             TimeoutSec=infinity\n",
            match self.name.kind() {
                Kind::Swap => "Swap",
                _ => "File System",
            },
            self.name,
            self.kind.replace('%', "%%"),
        );
        Ok(Generated::File { path, text })
    }
}

fn units_of(entry: &Entry<'_>, problems: &mut Vec<String>) -> Vec<Generated> {
    let &Entry {
        name,
        what,
        place,
        kind,
        options,
        automount,
        check,
    } = entry;
    let swap = name.kind() == Kind::Swap;
    let mut generated = Vec::new();
    let mut kept = Vec::new();
    let mut unit = String::from("[Unit]\nSourcePath=/etc/fstab\n");
    let (mut timeout, mut idle_timeout) = (None, None);
    let (mut automatic, mut required) = (true, true);
    // What starts it in place of the target of its kind.
    let mut starters: Vec<(&str, &str)> = Vec::new();
    // The system does not run without these.
    let mandatory = !swap && matches!(place, "/" | "/usr");
    let network = is_network(kind, options);
    for option in options.split(',') {
        let (key, value) = option.split_once('=').unwrap_or((option, ""));
        let dependency = match key {
            "noauto" | "nofail" | "x-systemd.wanted-by" | "x-systemd.required-by" if mandatory => {
                continue;
            }
            "noauto" => {
                automatic = false;
                continue;
            }
            "auto" => {
                automatic = true;
                continue;
            }
            "defaults" | "" => continue,
            // A disk that the network brings is waited for once it is up.
            "_netdev" if !swap && what.starts_with("/dev/") => {
                kept.push(option);
                if let Some(device) = Name::from_path(what, Kind::Device) {
                    generated.push(Generated::File {
                        path: format!("{device}.d/50-netdev-dependencies.conf"),
                        text: "[Unit]\nAfter=network-online.target network.target\n\
                               Wants=network-online.target\n"
                            .to_string(),
                    });
                }
                continue;
            }
            "nofail" => {
                required = false;
                kept.push(option);
                continue;
            }
            "fail" => {
                required = true;
                kept.retain(|s| *s != "nofail");
                continue;
            }
            "x-systemd.device-timeout" if what.starts_with("/dev/") => {
                if let Some(device) = Name::from_path(what, Kind::Device) {
                    generated.push(Generated::File {
                        path: format!("{device}.d/50-device-timeout.conf"),
                        text: format!("[Unit]\nJobTimeoutSec={value}\n"),
                    });
                }
                continue;
            }
            // The root is mounted, so there is something on its device.
            "x-systemd.makefs" if place == "/" => continue,
            "x-systemd.makefs" => {
                match entry.maker() {
                    Ok(maker) => {
                        let helper = maker.path();
                        unit.push_str(&format!("Requires={helper}\nAfter={helper}\n"));
                        generated.push(maker);
                    }
                    Err(problem) => problems.push(format!("cannot format {place}: {problem}")),
                }
                continue;
            }
            "x-systemd.mount-timeout" if !swap => {
                timeout = Some(value);
                continue;
            }
            "x-systemd.idle-timeout" => {
                idle_timeout = Some(value);
                continue;
            }
            "x-systemd.requires" => "Requires",
            "x-systemd.wants" => "Wants",
            "x-systemd.after" => "After",
            "x-systemd.before" => "Before",
            "x-systemd.requires-mounts-for" | "x-systemd.wants-mounts-for" => {
                let setting = match key {
                    "x-systemd.requires-mounts-for" => "RequiresMountsFor",
                    _ => "WantsMountsFor",
                };
                unit.push_str(&format!("{setting}={}\n", value.replace('%', "%%")));
                continue;
            }
            "x-systemd.wanted-by" | "x-systemd.required-by" if !swap => {
                match Name::parse(value) {
                    Some(_) if key == "x-systemd.wanted-by" => starters.push(("wants", value)),
                    Some(_) => starters.push(("requires", value)),
                    None => problems.push(format!("{option} of {place} names no unit")),
                }
                continue;
            }
            // The manager looks for it in the options of a mount unit.
            "x-systemd.device-bound" if !swap => {
                kept.push(option);
                continue;
            }
            "x-systemd.automount" | "x-systemd.growfs" => continue,
            _ if key.starts_with("x-systemd.") => {
                problems.push(format!("{option} of {place} has no effect"));
                continue;
            }
            _ if key.starts_with("x-mount.") => {
                kept.push(option);
                continue;
            }
            // Says that the mount stays until the end.
            "x-initrd.mount" if !swap => {
                kept.push(option);
                continue;
            }
            // Other `x-` options are for programs that read fstab.
            _ if key.starts_with("x-") || key == "comment" => continue,
            _ => {
                kept.push(option);
                continue;
            }
        };
        let named = Name::parse(value).or_else(|| {
            let Some(path) = normalize_path(value) else {
                return Name::parse(&format!("{value}.mount"));
            };
            let kind = if path.starts_with("/dev/") || path.starts_with("/sys/") {
                Kind::Device
            } else {
                Kind::Mount
            };
            Name::from_path(&path, kind)
        });
        let Some(other) = named else {
            problems.push(format!("{option} of {place} names no unit"));
            continue;
        };
        unit.push_str(&format!("{dependency}={other}\n"));
        if dependency == "Requires" || dependency == "Wants" {
            unit.push_str(&format!("After={other}\n"));
        }
    }
    let grows = options.split(',').any(|it| it == "x-systemd.growfs");
    if grows && swap {
        problems.push(format!("cannot grow {place}: it is a swap area"));
    }
    let target = if network {
        "remote-fs.target"
    } else if swap {
        "swap.target"
    } else {
        "local-fs.target"
    };
    if swap {
        unit.push_str(&format!("\n[Swap]\nWhat={}\n", place.replace('%', "%%")));
    } else {
        if !starters.is_empty() {
            unit.push_str(
                "DefaultDependencies=no\nConflicts=umount.target\nBefore=umount.target\n",
            );
        } else if required && place != "/" {
            // Nothing waits for a mount that may fail.
            unit.push_str(&format!("Before={target}\n"));
        }
        unit.push_str(check.unwrap_or_default());
        unit.push_str(&format!(
            "\n[Mount]\nWhat={}\nWhere={}\n",
            what.replace('%', "%%"),
            place.replace('%', "%%")
        ));
        if kind != "auto" {
            unit.push_str(&format!("Type={kind}\n"));
        }
        if let Some(timeout) = timeout {
            unit.push_str(&format!("TimeoutSec={timeout}\n"));
        }
    }
    if !kept.is_empty() {
        unit.push_str(&format!("Options={}\n", kept.join(",").replace('%', "%%")));
    }
    generated.push(Generated::File {
        path: name.to_string(),
        text: unit,
    });
    if grows && !swap {
        let (helper, file) = match place {
            "/" => (GROWS_ROOT.to_string(), GROWS_ROOT),
            _ => (format!("systemd-growfs@{}.service", name.stem()), GROWS),
        };
        // What needs the filesystems needs their room as well.
        if starters.is_empty() {
            generated.push(Generated::File {
                path: format!("{target}.d/50-order-{helper}.conf"),
                text: format!("[Unit]\nAfter={helper}\n"),
            });
        }
        generated.push(Generated::Link {
            path: format!("{name}.wants/{helper}"),
            target: format!("/etc/systemd/system/{file}"),
        });
    }
    let first = if automount {
        let waits = name.with_kind(Kind::Automount);
        let mut unit = String::from("[Unit]\nSourcePath=/etc/fstab\n\n[Automount]\n");
        unit.push_str(&format!("Where={}\n", place.replace('%', "%%")));
        if let Some(timeout) = idle_timeout {
            unit.push_str(&format!("TimeoutIdleSec={timeout}\n"));
        }
        generated.push(Generated::File {
            path: waits.to_string(),
            text: unit,
        });
        waits
    } else {
        name.clone()
    };
    if starters.is_empty() && (automatic || automount) {
        starters.push((if required { "requires" } else { "wants" }, target));
    }
    generated.extend(starters.iter().map(|(relation, starter)| Generated::Link {
        path: format!("{starter}.{relation}/{first}"),
        target: format!("../{first}"),
    }));
    generated
}

/// `LABEL=root` and its like as the link udev makes for it.
pub(crate) fn source(what: &str) -> String {
    for (tag, dir) in [
        ("LABEL=", "by-label"),
        ("UUID=", "by-uuid"),
        ("PARTLABEL=", "by-partlabel"),
        ("PARTUUID=", "by-partuuid"),
        ("ID=", "by-id"),
    ] {
        if let Some(value) = what.strip_prefix(tag) {
            return format!("/dev/disk/{dir}/{}", link_name(value.trim_matches('"')));
        }
    }
    what.to_string()
}

/// How udev writes a label in the name of a link: as `\x` and two digits what
/// is not a letter, a digit or one of a few other characters.
fn link_name(label: &str) -> String {
    let mut name = String::new();
    for c in label.chars() {
        if c.is_ascii() && !c.is_ascii_alphanumeric() && !"#+-.:=@_".contains(c) {
            name.push_str(&format!("\\x{:02x}", u32::from(c)));
        } else {
            name.push(c);
        }
    }
    name
}

/// The `\040` escapes of fstab.
fn unescape(field: &str) -> String {
    let mut text = String::new();
    let mut rest = field;
    while let Some(at) = rest.find('\\') {
        text.push_str(&rest[..at]);
        let code = rest
            .get(at + 1..at + 4)
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match code {
            Some(byte) => {
                text.push(byte as char);
                rest = &rest[at + 4..];
            }
            None => {
                text.push('\\');
                rest = &rest[at + 1..];
            }
        }
    }
    text.push_str(rest);
    text
}

/// A login on each of the first six virtual consoles, unless there is a
/// logind: it starts one on a console that someone switches to, and the
/// system's own units say what runs on the first. `logind` is the file that
/// its unit resolves to, which is `/dev/null` if it is masked.
pub fn local_getty(logind: Option<&Path>, template: &str) -> Vec<Generated> {
    if logind.is_some_and(|file| file != Path::new("/dev/null")) {
        return Vec::new();
    }
    let link = |n| Generated::Link {
        path: format!("getty.target.wants/getty@tty{n}.service"),
        target: template.to_string(),
    };
    (1..=6).map(link).collect()
}

/// A login on each serial console the kernel writes to, by the names of
/// `/sys/class/tty/console/active` or the `console=` of its command line.
pub fn getty(consoles: &str) -> Vec<Generated> {
    consoles
        .split_whitespace()
        // `tty0` and up are virtual terminals, whose logins units start.
        .filter(|tty| {
            !tty.strip_prefix("tty")
                .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()))
        })
        .map(|tty| Generated::Link {
            path: format!("getty.target.wants/serial-getty@{}.service", escape(tty)),
            target: "/etc/systemd/system/serial-getty@.service".to_string(),
        })
        .collect()
}
