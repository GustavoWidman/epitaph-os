//! The programs that say which devices the processes of a group may use.

use core::sync::atomic::{AtomicBool, Ordering};

use bpf::device::Request;
use cgroup::devices::{Attached, Hook, Program};
use vfs::{Access, Dev, DeviceUse, Errno, FileType, Path};

use super::{files::Dir, with_tree, Id, Tree};
use crate::sched;

/// Whether any group ever had a program.
static IN_USE: AtomicBool = AtomicBool::new(false);

/// `EPERM` unless the programs of the caller's group and of those above it
/// let it do `what` with the device `rdev`.
pub fn permit_device(kind: FileType, rdev: Dev, what: DeviceUse) -> vfs::Result<()> {
    if !IN_USE.load(Ordering::Relaxed) {
        return Ok(());
    }
    let opens = |access| matches!(what, DeviceUse::Open(all) if all.contains(access));
    let request = Request {
        block: kind == FileType::BlockDevice,
        make: what == DeviceUse::Make,
        read: opens(Access::READ),
        write: opens(Access::WRITE),
        major: rdev.major,
        minor: rdev.minor,
    };
    // The kernel itself is in no group.
    let task = sched::current();
    let Some(process) = task.user().map(|thread| thread.process().clone()) else {
        return Ok(());
    };
    let filters =
        with_tree(|tree| tree.effective_filters(process.membership().group(), Hook::Device));
    match filters
        .iter()
        .all(|filter| matches!(&filter.program,Program::Device(p) if p.allows(request)))
    {
        true => Ok(()),
        false => Err(Errno::EPERM),
    }
}

/// Has group `id` go on with the programs that it had at `hook` under the last
/// kernel, before anybody is in one or has a socket.
pub fn go_on_with_filters(id: Id, hook: Hook, attached: Attached) -> vfs::Result<()> {
    IN_USE.store(true, Ordering::Relaxed);
    with_tree(|tree| {
        tree.go_on_with_filters(id, hook, attached)?;
        super::refresh(tree, id, hook);
        Ok(())
    })
}

/// Runs `f` on the hierarchy and the group whose directory is at `path`, to
/// look at the programs of that or change them. `EBADF` if it is something
/// else.
pub fn change_filters<R>(
    path: Option<&Path>,
    f: impl FnOnce(&mut Tree, Id) -> vfs::Result<R>,
) -> vfs::Result<R> {
    let id = path.and_then(Dir::of).ok_or(Errno::EBADF)?.id();
    IN_USE.store(true, Ordering::Relaxed);
    with_tree(|tree| f(tree, id))
}
