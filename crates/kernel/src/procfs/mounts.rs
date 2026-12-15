//! The tables of mounts: `/proc/<pid>/mounts` and `/proc/<pid>/mountinfo`.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};

use spin::Once;
use vfs::{MountFlags, Path, PollEvents, PollHead};

use crate::{fs, poll::Head};

/// How often the mounts changed, and who waits to hear of it.
static CHANGES: AtomicU64 = AtomicU64::new(0);
static HEAD: Once<Arc<Head>> = Once::new();

/// Tells who polls the tables that the mounts changed.
pub fn changed() {
    CHANGES.fetch_add(1, Ordering::Relaxed);
    if let Some(head) = HEAD.get() {
        head.notify(PollEvents::PRI | PollEvents::ERR);
    }
}

/// What [`vfs::Inode::changes`] says of both tables.
pub(super) fn changes() -> (u64, Arc<dyn PollHead>) {
    let head = HEAD.call_once(|| Arc::new(Head::new())).clone();
    (CHANGES.load(Ordering::Relaxed), head)
}

/// `/proc/<pid>/mounts`, as seen from `root`.
pub(super) fn table(root: &Path) -> String {
    let mut out = String::new();
    for (mount, at) in seen_from(root) {
        let mode = if mount.read_only() { "ro" } else { "rw" };
        let _ = writeln!(
            out,
            "{} {} {} {mode}{}{} 0 0",
            source(&mount),
            escape(&at),
            mount.filesystem_name(),
            held(&mount),
            mount.filesystem().options()
        );
    }
    out
}

/// `/proc/<pid>/mountinfo`, as seen from `root`. No mount has optional
/// fields, which tell of propagation.
pub(super) fn info(root: &Path) -> String {
    let mode = |read_only| if read_only { "ro" } else { "rw" };
    let mut out = String::new();
    for (mount, at) in seen_from(root) {
        let dev = mount.filesystem().dev();
        let _ = writeln!(
            out,
            "{} {} {}:{} {} {} {}{} - {} {} {}{}",
            mount.mount_id(),
            mount.parent_mount_id(),
            dev.major,
            dev.minor,
            escape(&mount.mounted_part()),
            escape(&at),
            mode(mount.mount_flags().contains(MountFlags::RDONLY)),
            held(&mount),
            mount.filesystem_name(),
            source(&mount),
            mode(mount.filesystem().read_only()),
            mount.filesystem().options()
        );
    }
    out
}

/// The root of every mount with the name it has from `root`. One outside
/// it, such as the initramfs after `switch_root`, is left out.
fn seen_from(root: &Path) -> Vec<(Path, Vec<u8>)> {
    fs::vfs()
        .mount_roots()
        .into_iter()
        .map(|mount| {
            let at = mount.name_from(root);
            (mount, at)
        })
        .filter(|(_, at)| at.starts_with(b"/"))
        .collect()
}

fn source(mount: &Path) -> String {
    match mount.filesystem().source() {
        Some(source) => escape(source.as_bytes()),
        None => mount.filesystem_name().into(),
    }
}

/// The options of the mount itself, each after a comma.
fn held(mount: &Path) -> String {
    let flags = [
        (MountFlags::NOSUID, ",nosuid"),
        (MountFlags::NODEV, ",nodev"),
        (MountFlags::NOEXEC, ",noexec"),
    ];
    let mut out: String = flags
        .iter()
        .filter(|(flag, _)| mount.mount_flags().contains(*flag))
        .map(|&(_, option)| option)
        .collect();
    out.push_str(",relatime");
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
