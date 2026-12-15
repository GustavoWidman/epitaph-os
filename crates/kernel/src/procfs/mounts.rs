//! The tables of mounts: `/proc/<pid>/mounts` and `/proc/<pid>/mountinfo`.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::fmt::Write;

use spin::Once;
use vfs::{MountFlags, MountNs, Path, PollEvents, PollHead};

use crate::{cgroup, namespace::CgroupNs, poll::Head, process::current};

/// Who waits to hear that the mounts of some namespace changed.
static HEAD: Once<Arc<Head>> = Once::new();

/// Tells who polls the tables that the mounts changed.
pub fn changed() {
    if let Some(head) = HEAD.get() {
        head.notify(PollEvents::PRI | PollEvents::ERR);
    }
}

/// How often the mounts the caller sees changed.
pub(super) fn changes() -> u64 {
    current().thread().namespaces().mounts.changes()
}

pub(super) fn head() -> Arc<dyn PollHead> {
    HEAD.call_once(|| Arc::new(Head::new())).clone()
}

/// `/proc/<pid>/mounts`, as seen from `root`.
pub(super) fn table(mounts: &MountNs, root: &Path) -> String {
    let mut out = String::new();
    for (mount, at) in seen_from(mounts, root) {
        let mode = if mount.read_only() { "ro" } else { "rw" };
        let _ = writeln!(
            out,
            "{} {} {} {mode}{}{} 0 0",
            escape(&mount.filesystem_source()),
            escape(&at),
            mount.filesystem_name(),
            held(&mount),
            mount.filesystem().options()
        );
    }
    out
}

/// `/proc/<pid>/mountstats`, as seen from `root`.
pub(super) fn stats(mounts: &MountNs, root: &Path) -> String {
    let mut out = String::new();
    for (mount, at) in seen_from(mounts, root) {
        let _ = writeln!(
            out,
            "device {} mounted on {} with fstype {}",
            escape(&mount.filesystem_source()),
            escape(&at),
            mount.filesystem_name(),
        );
    }
    out
}

/// `/proc/<pid>/mountinfo`, as seen from `root`.
pub(super) fn info(mounts: &MountNs, root: &Path) -> String {
    let mode = |read_only| if read_only { "ro" } else { "rw" };
    let mut out = String::new();
    for (mount, at) in seen_from(mounts, root) {
        let dev = mount.filesystem().dev();
        let _ = writeln!(
            out,
            "{} {} {}:{} {} {} {}{}{} - {} {} {}{}",
            mount.mount_id(),
            mount.parent_mount_id(),
            dev.major,
            dev.minor,
            escape(&shown_part(&mount)),
            escape(&at),
            mode(mount.mount_flags().contains(MountFlags::RDONLY)),
            held(&mount),
            shared(&mount, root),
            mount.filesystem_name(),
            escape(&mount.filesystem_source()),
            mode(mount.filesystem_read_only()),
            mount.filesystem().options()
        );
    }
    out
}

/// The root of every mount with the name it has from `root`. One outside
/// it, such as the initramfs after `switch_root`, is left out.
fn seen_from(mounts: &MountNs, root: &Path) -> Vec<(Path, Vec<u8>)> {
    mounts
        .mount_roots()
        .into_iter()
        .filter_map(|mount| {
            let at = mount.name_within(root)?;
            Some((mount, at))
        })
        .collect()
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

/// A name with what separates fields and lines as octal escapes.
fn escape(name: &[u8]) -> String {
    let mut out = String::new();
    for chunk in name.utf8_chunks() {
        for char in chunk.valid().chars() {
            match char {
                ' ' | '\t' | '\n' | '\\' | '#' => {
                    let _ = write!(out, "\\{:03o}", u32::from(char));
                }
                _ => out.push(char),
            }
        }
        if !chunk.invalid().is_empty() {
            out.push(char::REPLACEMENT_CHARACTER);
        }
    }
    out
}
