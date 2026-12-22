//! The tables of mounts: `/proc/<pid>/mounts` and `/proc/<pid>/mountinfo`.

use alloc::{string::String, vec::Vec};
use core::fmt::Write;

use vfs::{MountFlags, MountNs, Path};

use crate::{cgroup, namespace::CgroupNs, process::current};

/// What is escaped in the path of a mount, as it ends a field or a line or
/// begins an escape.
const PATH: &str = " \t\n\\";
/// What is escaped in what is mounted, where Linux does it to `#` too.
const SOURCE: &str = " \t\n\\#";

/// How often the mounts the caller sees changed.
pub(super) fn changes() -> u64 {
    current().thread().namespaces().mounts.changes()
}

/// `/proc/<pid>/mounts`, as seen from `root`.
pub(super) fn table(mounts: &MountNs, root: &Path) -> String {
    let mut out = String::new();
    seen_from(mounts, root, |mount, at| {
        let mode = if mount.read_only() { "ro" } else { "rw" };
        let _ = writeln!(
            out,
            "{} {} {} {mode}{}{} 0 0",
            escape(&mount.filesystem_source(), SOURCE),
            escape(at, PATH),
            mount.filesystem_name(),
            held(mount),
            mount.filesystem().options()
        );
    });
    out
}

/// `/proc/<pid>/mountstats`, as seen from `root`.
pub(super) fn stats(mounts: &MountNs, root: &Path) -> String {
    let mut out = String::new();
    seen_from(mounts, root, |mount, at| {
        let _ = writeln!(
            out,
            "device {} mounted on {} with fstype {}",
            escape(&mount.filesystem_source(), SOURCE),
            escape(at, PATH),
            mount.filesystem_name(),
        );
    });
    out
}

/// `/proc/<pid>/mountinfo`, as seen from `root`.
pub(super) fn info(mounts: &MountNs, root: &Path) -> String {
    let mode = |read_only| if read_only { "ro" } else { "rw" };
    let mut out = String::new();
    seen_from(mounts, root, |mount, at| {
        let dev = mount.filesystem().dev();
        let _ = writeln!(
            out,
            "{} {} {}:{} {} {} {}{}{} - {} {} {}{}",
            mount.mount_id(),
            mount.parent_mount_id(),
            dev.major,
            dev.minor,
            escape(&shown_part(mount), PATH),
            escape(at, PATH),
            mode(mount.mount_flags().contains(MountFlags::RDONLY)),
            held(mount),
            shared(mount, root),
            mount.filesystem_name(),
            escape(&mount.filesystem_source(), SOURCE),
            mode(mount.filesystem_read_only()),
            mount.filesystem().options()
        );
    });
    out
}

/// The root of every mount with the name it has from `root`. One outside
/// it, such as the initramfs after `switch_root`, is left out.
fn seen_from(mounts: &MountNs, root: &Path, mut visit: impl FnMut(&Path, &[u8])) {
    mounts.visit_roots(|mount| {
        if let Some(at) = mount.name_within(root) {
            visit(mount, &at);
        }
    });
}

/// The part of its filesystem that the mount at `mount` shows the caller.
pub fn shown_part(mount: &Path) -> Vec<u8> {
    let part = cgroup::files::name_of(mount, CgroupNs::current().root());
    part.unwrap_or_else(|| mount.mounted_part())
}

/// The options of the mount itself, each after a comma.
fn held(mount: &Path) -> String {
    let flags = [
        (MountFlags::NOSUID, ",nosuid"),
        (MountFlags::NODEV, ",nodev"),
        (MountFlags::NOEXEC, ",noexec"),
        (MountFlags::NOATIME, ",noatime"),
        (MountFlags::NODIRATIME, ",nodiratime"),
        (MountFlags::RELATIME, ",relatime"),
        (MountFlags::NOSYMFOLLOW, ",nosymfollow"),
    ];
    let held = flags
        .iter()
        .filter(|(flag, _)| mount.mount_flags().contains(*flag))
        .map(|&(_, option)| option);
    held.chain(mount.owners().map(|_| ",idmapped")).collect()
}

/// The optional fields, which tell how the mount takes part in the changes
/// of others, each after a space.
fn shared(mount: &Path, root: &Path) -> String {
    let groups = mount.peer_groups(root);
    let mut out = String::new();
    if let Some(group) = groups.shared {
        let _ = write!(out, " shared:{group}");
    }
    if let Some(master) = groups.master {
        let _ = write!(out, " master:{master}");
    }
    if let Some(from) = groups
        .seen_master
        .filter(|_| groups.seen_master != groups.master)
    {
        let _ = write!(out, " propagate_from:{from}");
    }
    if groups.unbindable {
        out.push_str(" unbindable");
    }
    out
}

/// A name with the characters of `special` as octal escapes.
fn escape(name: &[u8], special: &str) -> String {
    let mut out = String::new();
    for chunk in name.utf8_chunks() {
        for char in chunk.valid().chars() {
            match special.contains(char) {
                true => {
                    let _ = write!(out, "\\{:03o}", u32::from(char));
                }
                false => out.push(char),
            }
        }
        if !chunk.invalid().is_empty() {
            out.push(char::REPLACEMENT_CHARACTER);
        }
    }
    out
}
