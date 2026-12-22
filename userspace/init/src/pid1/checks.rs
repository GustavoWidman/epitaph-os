//! Whether a unit's conditions and assertions hold on this system.

use std::cmp::Ordering;
use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

use unit::config::exec::capability;
use unit::config::Condition;
use unit::journal::matches;
use unit::specifier::Host;
use unit::value::{boolean, size};

use super::paths::{is_mount_point, not_empty};
use super::programs::is_executable;
use crate::sys::{self, c_string};
use crate::users;

pub struct Checks<'a> {
    pub host: &'a Host,
    /// The kernel's command line.
    pub command_line: &'a str,
    /// `/etc` had no machine ID when the system booted.
    pub first_boot: bool,
}

/// The first condition that keeps a unit from starting: one that has to hold
/// and does not, or the last of those of which one has to.
pub fn unmet<'c>(checks: &Checks<'_>, conditions: &'c [Condition]) -> Option<&'c Condition> {
    let holds = |condition: &Condition| {
        // What cannot be told is no reason to start.
        checks
            .test(&condition.test, &condition.argument)
            .is_some_and(|holds| holds != condition.negated)
    };
    let mut alternatives = conditions.iter().filter(|condition| condition.triggering);
    let last = alternatives.clone().next_back();
    let any = last.is_none() || alternatives.any(holds);
    conditions
        .iter()
        .filter(|condition| !condition.triggering)
        .find(|condition| !holds(condition))
        .or(last.filter(|_| !any))
}

impl Checks<'_> {
    /// `None` if there is no way to tell.
    fn test(&self, test: &str, argument: &str) -> Option<bool> {
        let path = Path::new(argument);
        Some(match test {
            "PathExists" => path.exists(),
            "PathExistsGlob" => !sys::glob(argument).is_empty(),
            "PathIsDirectory" => path.is_dir(),
            "PathIsSymbolicLink" => path.is_symlink(),
            "PathIsSocket" => fs::metadata(path).is_ok_and(|found| found.file_type().is_socket()),
            "PathIsMountPoint" => is_mount_point(argument),
            "PathIsReadWrite" => path.exists() && !is_read_only(argument),
            "DirectoryNotEmpty" => not_empty(argument),
            "FileNotEmpty" => {
                fs::metadata(path).is_ok_and(|found| found.is_file() && found.len() > 0)
            }
            "FileIsExecutable" => is_executable(argument),
            "User" => match argument {
                "@system" => true,
                name => users::user(name).is_some_and(|user| user.uid == 0),
            },
            "Group" => users::group(argument) == Some(0),
            "KernelCommandLine" => self.command_line.split_whitespace().any(|word| {
                word == argument
                    || !argument.contains('=')
                        && word.split_once('=').is_some_and(|(key, _)| key == argument)
            }),
            "KernelVersion" => versions(argument, &self.host.kernel_release),
            "Version" => match argument.split_once(char::is_whitespace) {
                Some(("kernel", rest)) => versions(rest, &self.host.kernel_release),
                Some(("systemd", rest)) => versions(rest, SYSTEMD),
                _ => versions(argument, &self.host.kernel_release),
            },
            "OSRelease" => argument
                .split_whitespace()
                .all(|word| os_release(word, &self.host.os_release)),
            "KernelModuleLoaded" => {
                let name = argument.replace('-', "_");
                let modules = fs::read_to_string("/proc/modules").unwrap_or_default();
                let loaded = |line: &str| line.split(' ').next() == Some(name.as_str());
                modules.lines().any(loaded) || Path::new("/sys/module").join(&name).exists()
            }
            // The manager has every capability the kernel knows.
            "Capability" => capability(argument).is_some(),
            "ControlGroupController" => {
                let root = super::cgroups::ROOT;
                let held = fs::read_to_string(format!("{root}/cgroup.controllers"));
                let held = held.unwrap_or_default();
                argument == "v2" && Path::new(root).join("cgroup.procs").exists()
                    || argument
                        .split_whitespace()
                        .all(|want| held.split_whitespace().any(|have| have == want))
                        && argument != "v2"
            }
            "Architecture" => argument == "native" || argument == self.host.architecture,
            "Host" => {
                argument.eq_ignore_ascii_case(&self.host.machine_id)
                    || argument.eq_ignore_ascii_case(&self.host.boot_id)
                    || matches(argument, &self.host.hostname)
            }
            "Environment" => match argument.split_once('=') {
                Some((name, value)) => std::env::var(name).is_ok_and(|held| held == value),
                None => std::env::var_os(argument).is_some(),
            },
            "FirstBoot" => boolean(argument)? == self.first_boot,
            "NeedsUpdate" => needs_update(argument),
            "Virtualization" => virtualization(argument),
            "ACPower" => boolean(argument)?,
            "CPUs" => {
                // SAFETY: no pointers.
                let count = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
                let (order, wanted) = comparison(argument);
                order(u64::try_from(count).ok()?.cmp(&wanted.parse().ok()?))
            }
            "Memory" => {
                let text = fs::read_to_string("/proc/meminfo").ok()?;
                let line = text
                    .lines()
                    .find_map(|line| line.strip_prefix("MemTotal:"))?;
                let held: u64 = line.split_whitespace().next()?.parse().ok()?;
                let (order, wanted) = comparison(argument);
                order((held * 1024).cmp(&size(wanted)?))
            }
            "CPUFeature" => {
                let text = fs::read_to_string("/proc/cpuinfo").ok()?;
                text.lines()
                    .filter(|line| line.starts_with("flags") || line.starts_with("Features"))
                    .any(|line| line.split_whitespace().any(|flag| flag == argument))
            }
            "Firmware" => match argument {
                "uefi" => Path::new("/sys/firmware/efi").exists(),
                "device-tree" => Path::new("/sys/firmware/devicetree").exists(),
                _ => return None,
            },
            "Security" => match argument {
                "audit" => false,
                "tpm2" => not_empty("/sys/class/tpmrm"),
                "apparmor" => fs::read("/sys/module/apparmor/parameters/enabled")
                    .is_ok_and(|text| text.starts_with(b"Y")),
                "selinux" | "smack" | "ima" | "tomoyo" | "cvm" | "measured-uki"
                | "uefi-secureboot" => false,
                _ => return None,
            },
            "Credential" => ["/run/credentials/@system", "/run/credentials/@encrypted"]
                .iter()
                .any(|place| Path::new(place).join(argument).exists()),
            _ => return None,
        })
    }
}

/// The version of systemd whose behavior this manager follows.
const SYSTEMD: &str = "260";

fn is_read_only(path: &str) -> bool {
    let path = c_string(path);
    let mut found = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: the kernel fills in `found`, for which zeroes are valid.
    unsafe {
        libc::statvfs(path.as_ptr(), found.as_mut_ptr());
        found.assume_init().f_flag & libc::ST_RDONLY != 0
    }
}

fn needs_update(place: &str) -> bool {
    if is_read_only(place) {
        return false;
    }
    let modified = |path: &str| fs::symlink_metadata(path).and_then(|found| found.modified());
    match (modified("/usr"), modified(&format!("{place}/.updated"))) {
        (Ok(system), Ok(updated)) => system > updated,
        _ => true,
    }
}

fn virtualization(argument: &str) -> bool {
    let container = Path::new("/run/systemd/container").exists();
    let vendor = fs::read_to_string("/sys/class/dmi/id/sys_vendor").unwrap_or_default();
    let processor = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let flagged = processor
        .lines()
        .any(|line| line.starts_with("flags") && line.contains(" hypervisor"));
    let machine =
        vendor.contains("QEMU") || flagged || in_device_tree(Path::new("/proc/device-tree"));
    match argument {
        "vm" => machine && !container,
        "container" => container,
        "private-users" => fs::read_to_string("/proc/self/uid_map")
            .is_ok_and(|map| map.split_whitespace().nth(2) != Some("4294967295")),
        "qemu" => machine,
        argument => boolean(argument).is_some_and(|wanted| wanted == (machine || container)),
    }
}

/// Whether the device tree at `tree` is that of a virtual machine: it names a
/// hypervisor, QEMU's configuration device or the machine that has no name.
fn in_device_tree(tree: &Path) -> bool {
    let qemu = |entry: fs::DirEntry| entry.file_name().to_string_lossy().contains("fw-cfg");
    tree.join("hypervisor/compatible").exists()
        || fs::read_dir(tree).is_ok_and(|entries| entries.flatten().any(qemu))
        || fs::read(tree.join("compatible")).is_ok_and(|text| text == b"linux,dummy-virt\0")
}

type Order = fn(Ordering) -> bool;

/// Splits a comparison operator off the front. There is `=` without one.
fn comparison(text: &str) -> (Order, &str) {
    const OPERATORS: [(&str, Order); 9] = [
        ("<=", Ordering::is_le),
        (">=", Ordering::is_ge),
        ("!=", Ordering::is_ne),
        ("<>", Ordering::is_ne),
        ("==", Ordering::is_eq),
        ("$=", Ordering::is_eq),
        ("=", Ordering::is_eq),
        ("<", Ordering::is_lt),
        (">", Ordering::is_gt),
    ];
    let text = text.trim();
    for (operator, order) in OPERATORS {
        if let Some(rest) = text.strip_prefix(operator) {
            return (order, rest.trim());
        }
    }
    (Ordering::is_eq, text)
}

/// Whether `held` is as every comparison of `wanted` has it. A version with no
/// operator before it is a shell pattern.
fn versions(wanted: &str, held: &str) -> bool {
    let mut words = wanted.split_whitespace();
    while let Some(word) = words.next() {
        let operators = ['<', '>', '=', '!', '$'];
        let holds = match word.starts_with(operators) {
            false => matches(word, held),
            true => {
                let (order, version) = comparison(word);
                // `>= 6.1` has its version in the next word.
                let version = match version {
                    "" => words.next().unwrap_or_default(),
                    version => version,
                };
                order(compare(held, version))
            }
        };
        if !holds {
            return false;
        }
    }
    true
}

/// Compares versions by their numbers and the words between them.
fn compare(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a, b);
    loop {
        let skip = |text: &str| -> usize {
            text.find(|char: char| char.is_ascii_alphanumeric())
                .unwrap_or(text.len())
        };
        (a, b) = (&a[skip(a)..], &b[skip(b)..]);
        if a.is_empty() || b.is_empty() {
            return a.len().min(1).cmp(&b.len().min(1));
        }
        let digits = a.starts_with(|char: char| char.is_ascii_digit());
        if digits != b.starts_with(|char: char| char.is_ascii_digit()) {
            // A number is newer than a word.
            return if digits {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let part = |text: &'_ str| -> usize {
            text.find(|char: char| !char.is_ascii_alphanumeric() || char.is_ascii_digit() != digits)
                .unwrap_or(text.len())
        };
        let ((left, rest_a), (right, rest_b)) = (a.split_at(part(a)), b.split_at(part(b)));
        let order = match digits {
            true => {
                let number = |text: &str| text.parse::<u64>().unwrap_or(u64::MAX);
                number(left).cmp(&number(right))
            }
            false => left.cmp(right),
        };
        if order.is_ne() {
            return order;
        }
        (a, b) = (rest_a, rest_b);
    }
}

/// One `KEY=value` or `KEY>=value` against `/etc/os-release`.
fn os_release(word: &str, held: &[(String, String)]) -> bool {
    let Some(at) = word.find(['<', '>', '=', '!', '$']) else {
        return false;
    };
    let (key, rest) = word.split_at(at);
    let held = held.iter().find(|(name, _)| name == key);
    let held = held.map_or("", |(_, value)| value);
    match rest.strip_prefix('=').filter(|rest| !rest.starts_with('=')) {
        Some(value) => held == value,
        None => {
            let (order, value) = comparison(rest);
            order(compare(held, value))
        }
    }
}
