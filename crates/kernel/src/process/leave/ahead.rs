//! What the record of programs reads from disks, read while they still run.

use alloc::sync::Arc;

use abi::Errno;
use vfs::{places::LookAhead, Path};

use super::super::{next_after, Thread};
use crate::{fs::places::is_on_disk, log, sched::reschedule_if_needed, time};

/// How many mappings to look at with the lock of their memory held.
const TOGETHER: usize = 256;

/// Looks up the names of the files that programs have, so that a record made
/// soon after waits for no disk when it does the same. A kernel makes the
/// programs of the last one without a look at a directory, and may have none of
/// theirs in memory. What programs open meanwhile, and what is on its way through
/// a socket, is left to the record.
///
/// This holds one of their files at a time, for as long as a look at its names
/// takes. It ends early if there is no memory for more.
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
        if let Some(thread) = threads().find(|thread| thread.live_mm().is_some()) {
            look_at_memory(thread, ahead)?;
        }
        let mut files = None;
        for thread in threads() {
            if let Some(namespaces) = thread.live_namespaces() {
                ahead.tree(&namespaces.mounts)?;
            }
            if let Some((root, working, _)) = thread.live_fs().map(|fs| fs.all()) {
                ahead.path(&root)?;
                ahead.path(&working)?;
            }
            let own = thread.live_files().map(|files| Arc::as_ptr(&files));
            if files != own {
                files = own;
                look_at_files(thread, ahead)?;
            }
            reschedule_if_needed();
        }
    }
    Ok(())
}

fn look_at_files(thread: &Thread, ahead: &mut LookAhead<'_>) -> Result<(), Errno> {
    let mut next = 0;
    // The table is let go for each look, as its files would stay open with it.
    while let Some((number, path)) = open_from(thread, next) {
        next = number + 1;
        if let Some(path) = path {
            ahead.path(&path)?;
        }
        reschedule_if_needed();
    }
    Ok(())
}

/// The first descriptor of `thread` from `first` on, and the place of its file.
fn open_from(thread: &Thread, first: usize) -> Option<(usize, Option<Path>)> {
    let files = thread.live_files()?;
    let number = files.next_open(first)?;
    // Another thread may close it meanwhile.
    let file = files.get(number).ok();
    let path = file.and_then(|file| file.path().cloned());
    Some((number as usize, path))
}

/// Looks at the program and at the files that are mapped.
fn look_at_memory(thread: &Thread, ahead: &mut LookAhead<'_>) -> Result<(), Errno> {
    let program = |mm: Arc<super::Mm>| mm.with(|space| space.image().exe.clone());
    if let Some(program) = thread.live_mm().and_then(program) {
        ahead.path(&program)?;
    }
    let mut next = 0;
    while let Some(mm) = thread.live_mm() {
        let (mut end, mut found) = (None, None);
        mm.with(|space| {
            for vma in space.vmas_from(next).take(TOGETHER) {
                end = Some(vma.end.as_u64());
                found = vma.file().filter(|path| !ahead.has(path)).cloned();
                if found.is_some() {
                    break;
                }
            }
        });
        // A program that ends meanwhile gives its memory back at once.
        drop(mm);
        let Some(end) = end else {
            break;
        };
        next = end;
        if let Some(path) = found {
            ahead.path(&path)?;
        }
        reschedule_if_needed();
    }
    Ok(())
}
