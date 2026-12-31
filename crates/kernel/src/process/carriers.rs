//! The programs that carry packets for the kernel, as those of a VPN and virtual
//! machines do. An NFS server may be behind one, and as long as that is to
//! answer, they rest after all others.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use vfs::OpenFile;

use super::{Process, Shared, Thread};
use crate::{
    fs::nfs,
    kexec::memory::push,
    mm::user::{Backing, Vma},
    netdev::tun::{self, TunFile},
    sched,
};

/// How many descriptors to look at with the lock of their table held.
const TOGETHER: usize = 64;

/// The processes with a queue of a TUN or TAP device that takes packets, if
/// there is an NFS server. One that has files there itself is not among them:
/// it could wait for a server that is at rest, or give it more to do. Programs
/// may run meanwhile, and whatever they close is gone at once.
pub fn all() -> Result<Vec<Arc<Process>>, Errno> {
    let mut all = Vec::new();
    if !nfs::is_in_use() || !tun::is_any_in_use()? {
        return Ok(all);
    }
    let mut last = 0;
    while let Some(process) = super::next_after(last).map_err(|_| Errno::EAGAIN)? {
        last = process.pid();
        if carries(&process)? {
            push(&mut all, process)?;
        }
        sched::reschedule_if_needed();
    }
    Ok(all)
}

/// What the descriptors of a process lead to.
#[derive(Default)]
struct Found {
    has_queue: bool,
    has_served: bool,
}

impl Found {
    fn add(&mut self, thread: &Thread) {
        let mut look = |file: &OpenFile| {
            self.has_served |= file.path().is_some_and(nfs::has);
            let takes_packets = || {
                file.ops_as::<TunFile>()
                    .is_some_and(|it| it.takes_packets())
            };
            self.has_queue |= file.is_ops::<TunFile>() && takes_packets();
        };
        let mut first = Some(0);
        while let Some(from) = first {
            let next = thread.with_files(|files| files.look_at(from, TOGETHER, &mut look));
            first = next.flatten();
            sched::reschedule_if_needed();
        }
    }
}

fn carries(process: &Process) -> Result<bool, Errno> {
    let threads = process.tasks()?;
    let threads = || threads.iter().filter_map(|task| task.user());
    let mut found = Found::default();
    // Most threads share the table of the one before.
    let mut last = 0;
    for thread in threads() {
        let files = thread.identity(Shared::Files);
        if last != files {
            last = files;
            found.add(thread);
        }
    }
    let is_served = |vma: &Vma| match &vma.backing {
        Backing::Object { object, .. } => object.file().is_some_and(nfs::has),
        Backing::Anonymous => false,
    };
    let maps_served = |thread: &Thread| thread.with_space(|space| space.vmas().any(is_served));
    let is_apart = found.has_queue && !found.has_served;
    Ok(is_apart && !threads().find_map(maps_served).unwrap_or(false))
}
