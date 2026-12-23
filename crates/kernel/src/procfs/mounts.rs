//! The tables of mounts: `/proc/<pid>/mounts` and `/proc/<pid>/mountinfo`.

use alloc::{string::String, vec::Vec};
use core::fmt::Write;

use vfs::{
    flags::{DIRSYNC, SYNC},
    MountFlags, MountNs, Path, Synchrony,
};

use super::text::{Lines, Piece, FIELD, SOURCE};
use crate::{cgroup, namespace::CgroupNs, process::current};

/// How often the mounts the caller sees changed.
pub(super) fn changes() -> u64 {
    current().thread().namespaces().mounts.changes()
}

/// Adds the type of the filesystem at `mount`, with whose files it shows.
fn push_kind(out: &mut Lines, mount: &Path) {
    out.push(mount.filesystem_name());
    if let Some(subtype) = mount.filesystem().subtype() {
        out.push(".");
        out.push_name(subtype.as_bytes(), FIELD);
    }
}

/// `/proc/<pid>/mounts`, as seen from `root`.
pub(super) fn table(mounts: &MountNs, root: &Path, piece: &mut Piece) {
    seen_from(mounts, root, piece, |out, mount, at| {
        out.push_name(&mount.filesystem_source(), SOURCE);
        out.push(" ");
        out.push_name(at, FIELD);
        out.push(" ");
        push_kind(out, mount);
        let _ = writeln!(
            out,
            " {}{}{}{} 0 0",
            mode(mount.read_only()),
            synchronous(mount),
            held(mount),
            mount.filesystem().options()
        );
    });
}

/// `/proc/<pid>/mountstats`, as seen from `root`.
pub(super) fn stats(mounts: &MountNs, root: &Path, piece: &mut Piece) {
    seen_from(mounts, root, piece, |out, mount, at| {
        out.push("device ");
        out.push_name(&mount.filesystem_source(), SOURCE);
        out.push(" mounted on ");
        out.push_name(at, FIELD);
        out.push(" with fstype ");
        push_kind(out, mount);
        out.push("\n");
    });
}

/// `/proc/<pid>/mountinfo`, as seen from `root`.
pub(super) fn info(mounts: &MountNs, root: &Path, piece: &mut Piece) {
    seen_from(mounts, root, piece, |out, mount, at| {
        let dev = mount.filesystem().dev();
        let _ = write!(
            out,
            "{} {} {}:{} ",
            mount.mount_id(),
            mount.parent_mount_id(),
            dev.major,
            dev.minor,
        );
        out.push_name(&shown_part(mount), FIELD);
        out.push(" ");
        out.push_name(at, FIELD);
        let _ = write!(
            out,
            " {}{}{} - ",
            mode(mount.mount_flags().contains(MountFlags::RDONLY)),
            held(mount),
            shared(mount, root),
        );
        push_kind(out, mount);
        out.push(" ");
        out.push_name(&mount.filesystem_source(), SOURCE);
        let _ = writeln!(
            out,
            " {}{}{}",
            mode(mount.filesystem_read_only()),
            synchronous(mount),
            mount.filesystem().options()
        );
    });
}

fn mode(read_only: bool) -> &'static str {
    if read_only {
        "ro"
    } else {
        "rw"
    }
}

/// The options that make the whole filesystem synchronous, each after a comma.
fn synchronous(mount: &Path) -> &'static str {
    match mount.filesystem().synchrony().map_or(0, Synchrony::get) {
        0 => "",
        SYNC => ",sync",
        DIRSYNC => ",dirsync",
        _ => ",sync,dirsync",
    }
}

/// Has `write` write the root of every mount in `piece`, with the name it has
/// from `root`. One outside it, such as the initramfs after `switch_root`, is
/// left out.
fn seen_from(
    mounts: &MountNs,
    root: &Path,
    piece: &mut Piece,
    write: impl Fn(&mut Lines, &Path, &[u8]),
) {
    mounts.visit_roots_from(piece.from(), |mount| {
        let takes = piece.takes(mount.mount_id());
        if takes {
            if let Some(at) = mount.name_within(root) {
                write(&mut piece.lines, mount, &at);
            }
        }
        takes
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
