//! What the record of programs reads from disks, read while they still run.

use abi::Errno;
use vfs::{places::LookAhead, MountNs};

use super::super::{next_after, Shared, Thread};
use crate::{fs::places::is_on_disk, log, sched::reschedule_if_needed, time};

/// How many mappings to look at with the lock of their memory held.
const TOGETHER: usize = 256;

/// Looks up the names of the files that programs have, so that a record made
/// soon after waits for no disk when it does the same. A kernel makes the
/// programs of the last one without a look at a directory, and may have none of
/// theirs in memory. What programs open meanwhile, what is on its way through a
/// socket, and files of mounts that are in no tree, are left to the record.
///
/// This has no reference to anything that programs close, leave or unmap, which
/// they do meanwhile. It ends early if there is no memory for more.
pub fn look_up_names() {
    let start = time::now();
    let mut ahead = LookAhead::new(&is_on_disk);
    let whole = look(&mut ahead).is_ok();
    let ms = time::now().saturating_duration_since(start).as_millis();
    let names = ahead.names();
    let so_far = if whole { "" } else { ", and not the others" };
    log!(
        Info,
        "Epitaph looked up {names} names ahead in {ms} ms{so_far}"
    );
}

fn look(ahead: &mut LookAhead<'_>) -> Result<(), Errno> {
    let mut last = 0;
    while let Some(process) = next_after(last).map_err(|_| Errno::EAGAIN)? {
        last = process.pid();
        let threads = process.tasks()?;
        let threads = || threads.iter().filter_map(|task| task.user());
        // All that are not over have the same memory.
        if let Some(thread) = threads().find(|thread| thread.identity(Shared::Memory) != 0) {
            look_at_memory(thread, ahead)?;
        }
        let mut files = 0;
        for thread in threads() {
            look_at_places(thread, ahead)?;
            // Most have the table of the one before.
            let own = thread.identity(Shared::Files);
            if files != own {
                files = own;
                look_at_files(thread, ahead)?;
            }
            reschedule_if_needed();
        }
    }
    Ok(())
}

/// Looks at the mounts that the thread sees, and at its two directories.
fn look_at_places(thread: &Thread, ahead: &mut LookAhead<'_>) -> Result<(), Errno> {
    ahead.tree(&|look: &mut dyn FnMut(&MountNs)| {
        if let Some(namespaces) = &thread.resources.peek().namespaces {
            look(&namespaces.mounts);
        }
    })?;
    let note = |ahead: &mut LookAhead<'_>| {
        let resources = thread.resources.peek();
        resources.fs.as_ref().is_some_and(|fs| ahead.note_place(fs))
    };
    while note(ahead) {
        ahead.look()?;
    }
    Ok(())
}

fn look_at_files(thread: &Thread, ahead: &mut LookAhead<'_>) -> Result<(), Errno> {
    let mut next = Some(0);
    while let Some(first) = next {
        let found = thread.with_files(|files| {
            files.look_at(first, 1, |file| {
                if let Some(path) = file.path() {
                    ahead.note(path);
                }
            })
        });
        next = found.flatten();
        ahead.look()?;
        reschedule_if_needed();
    }
    Ok(())
}

/// Looks at the program and at the files that are mapped.
fn look_at_memory(thread: &Thread, ahead: &mut LookAhead<'_>) -> Result<(), Errno> {
    thread.with_space(|space| space.image().exe.as_ref().map(|exe| ahead.note(exe)));
    ahead.look()?;
    let mut next = Some(0);
    while let Some(first) = next {
        let end = thread.with_space(|space| {
            let mut end = None;
            for vma in space.vmas_from(first).take(TOGETHER) {
                end = Some(vma.end.as_u64());
                if vma.file().is_some_and(|path| ahead.note(path)) {
                    break;
                }
            }
            end
        });
        next = end.flatten();
        ahead.look()?;
        reschedule_if_needed();
    }
    Ok(())
}
